//! Program texts come from Fluent catalogs in `locales/`. English is the base
//! and the fallback for every missing message.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use spk_format::Finding;
use unic_langid::LanguageIdentifier;

const CATALOGS: &[(&str, &str)] = &[
    ("en", include_str!("../locales/en/nasdepot.ftl")),
    ("de", include_str!("../locales/de/nasdepot.ftl")),
];

type Bundle = (&'static str, FluentBundle<FluentResource>);

static BUNDLES: OnceLock<Vec<Bundle>> = OnceLock::new();
static LANGUAGE: AtomicUsize = AtomicUsize::new(0);

fn bundles() -> &'static [Bundle] {
    BUNDLES.get_or_init(|| {
        CATALOGS
            .iter()
            .map(|(code, source)| {
                let id: LanguageIdentifier = code.parse().unwrap_or_default();
                let mut bundle = FluentBundle::new_concurrent(vec![id]);
                bundle.set_use_isolating(false);
                let resource = FluentResource::try_new((*source).to_owned())
                    .unwrap_or_else(|(resource, _)| resource);
                let _ = bundle.add_resource(resource);
                (*code, bundle)
            })
            .collect()
    })
}

fn index_of(language: &str) -> Option<usize> {
    let primary = language
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    CATALOGS.iter().position(|(code, _)| *code == primary)
}

/// Sets the process language from `NASDEPOT_LANGUAGE` or the locale variables.
pub fn init() {
    let own = crate::setting("LANGUAGE").and_then(|value| value.into_string().ok());
    let language = own
        .into_iter()
        .chain(
            ["LC_ALL", "LC_MESSAGES", "LANG"]
                .iter()
                .filter_map(|name| std::env::var(name).ok()),
        )
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    set_language(&language);
}

/// Changes the process language. Unknown languages are ignored.
pub fn set_language(language: &str) {
    if let Some(index) = index_of(language) {
        LANGUAGE.store(index, Ordering::Relaxed);
    }
}

/// Code of the process language.
pub fn language() -> &'static str {
    CATALOGS
        .get(LANGUAGE.load(Ordering::Relaxed))
        .map_or("en", |(code, _)| code)
}

/// The catalog language for `language`, or the process language.
pub fn choose(language: Option<&str>) -> &'static str {
    language
        .and_then(index_of)
        .and_then(|i| CATALOGS.get(i))
        .map_or_else(self::language, |(code, _)| code)
}

/// Picks a catalog language from an HTTP `Accept-Language` header.
pub fn negotiate(accept_language: &str) -> &'static str {
    let mut best: Option<(f32, usize)> = None;
    for part in accept_language.split(',').take(32) {
        let mut pieces = part.trim().split(';');
        let tag = pieces.next().unwrap_or_default();
        let quality = pieces
            .find_map(|p| p.trim().strip_prefix("q="))
            .and_then(|q| q.parse::<f32>().ok())
            .unwrap_or(1.0);
        if let Some(index) = index_of(tag)
            && best.is_none_or(|(q, _)| quality > q)
        {
            best = Some((quality, index));
        }
    }
    best.and_then(|(_, index)| CATALOGS.get(index))
        .map_or_else(language, |(code, _)| code)
}

fn format(language: &str, id: &str, attribute: Option<&str>, args: &[(&str, String)]) -> String {
    let mut values = FluentArgs::new();
    for (name, value) in args {
        values.set(*name, FluentValue::from(value.clone()));
    }
    let all = bundles();
    let preferred = all.iter().find(|(code, _)| *code == language);
    for (_, bundle) in preferred.into_iter().chain(all.first()) {
        let pattern = bundle.get_message(id).and_then(|m| match attribute {
            Some(name) => m.get_attribute(name).map(|a| a.value()),
            None => m.value(),
        });
        if let Some(pattern) = pattern {
            let mut errors = Vec::new();
            return bundle
                .format_pattern(pattern, Some(&values), &mut errors)
                .into_owned();
        }
    }
    id.to_owned()
}

/// Message `id` in `language`, falling back to English and then to the id.
pub fn tr_in(language: &str, id: &str, args: &[(&str, String)]) -> String {
    format(language, id, None, args)
}

/// Message `id` in the process language.
pub fn tr(id: &str, args: &[(&str, String)]) -> String {
    tr_in(language(), id, args)
}

/// Text of a lint finding.
pub fn finding(language: &str, finding: &Finding) -> String {
    tr_in(language, &format!("lint-{}", finding.code), &finding.args)
}

/// Why a finding matters and how to fix it.
pub fn finding_help(language: &str, code: &str) -> String {
    format(language, &format!("lint-{code}"), Some("help"), &[])
}

/// `t!("id")` or `t!("id", name = value, ...)` in the process language.
#[macro_export]
macro_rules! t {
    ($id:expr) => {
        $crate::i18n::tr($id, &[])
    };
    ($id:expr, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::tr($id, &[$((stringify!($name), $value.to_string())),+])
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// Message ids with their attributes and placeholders.
    fn shape(source: &str) -> BTreeMap<String, BTreeSet<String>> {
        let resource = fluent_syntax::parser::parse(source).unwrap();
        let mut out = BTreeMap::new();
        for entry in &resource.body {
            let fluent_syntax::ast::Entry::Message(m) = entry else {
                continue;
            };
            let text = format!("{m:?}");
            let mut parts: BTreeSet<String> = text
                .match_indices("VariableReference { id: Identifier { name: \"")
                .map(|(at, hit)| {
                    let rest = &text[at + hit.len()..];
                    format!("${}", &rest[..rest.find('"').unwrap()])
                })
                .collect();
            parts.extend(m.attributes.iter().map(|a| format!(".{}", a.id.name)));
            assert!(out.insert(m.id.name.to_owned(), parts).is_none());
        }
        out
    }

    #[test]
    fn german_and_english_have_the_same_messages_and_placeholders() {
        let english = shape(CATALOGS[0].1);
        assert!(english.len() > 100);
        assert_eq!(english, shape(CATALOGS[1].1));
    }

    #[test]
    fn every_finding_has_a_text_and_a_help_text() {
        let english = shape(CATALOGS[0].1);
        for code in spk_format::CODES {
            let parts = english
                .get(&format!("lint-{code}"))
                .unwrap_or_else(|| panic!("lint-{code}"));
            assert!(parts.contains(".help"), "lint-{code}.help");
        }
        for id in english.keys().filter(|id| id.starts_with("lint-")) {
            assert!(
                spk_format::CODES.contains(&&id[5..]) || id.starts_with("lint-sum-"),
                "{id} belongs to no finding"
            );
        }
    }

    #[test]
    fn negotiates_and_falls_back() {
        assert_eq!(negotiate("de-DE,de;q=0.9,en;q=0.8"), "de");
        assert_eq!(negotiate("fr-FR,en;q=0.5"), "en");
        assert_eq!(tr_in("de", "does-not-exist", &[]), "does-not-exist");
        assert_eq!(choose(Some("de")), "de");
    }
}
