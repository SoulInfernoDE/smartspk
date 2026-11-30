//! Workflows of a CI that may upload without a stored secret. The CI's server signs
//! a statement about the workflow that is running (OpenID Connect), valid for some
//! minutes and for one recipient. Only what an identity names exactly is accepted:
//! numbers of repository and owner, which nobody can take over by renaming, the
//! file of the workflow and what it runs for.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::{Map, Value};
use smartspk_db::Identity;

use crate::t;
use crate::vouch::Claims;

pub const GITHUB: &str = "github";
pub const FORGEJO: &str = "forgejo";
/// The issuer of github.com.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Longer ones are none.
pub const MAX_TOKEN: usize = 8 * 1024;
const MAX_KEYS: usize = 32;
/// Clocks may differ by so much.
const TOLERANCE: i64 = 60;
/// Older statements are not accepted, however long they claim to be valid.
const MAX_AGE: i64 = 15 * 60;

/// The token an identity uploads with.
pub fn token_name(identity: &str) -> String {
    format!("{}{identity}", crate::token::IDENTITY)
}

/// Whether a text can be such a statement: three parts, the first one JSON.
pub fn looks_like(text: &str) -> bool {
    text.len() <= MAX_TOKEN
        && text.starts_with("eyJ")
        && text.split('.').count() == 3
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// A statement nobody has examined yet.
pub struct Statement<'a> {
    algorithm: String,
    key: String,
    body: Map<String, Value>,
    signed: &'a str,
    signature: Vec<u8>,
}

impl std::fmt::Debug for Statement<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Statement")
    }
}

fn object(part: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn text<'a>(map: &'a Map<String, Value>, name: &str) -> &'a str {
    map.get(name).and_then(Value::as_str).unwrap_or_default()
}

impl<'a> Statement<'a> {
    pub fn parse(text_of_it: &'a str) -> Option<Self> {
        if !looks_like(text_of_it) {
            return None;
        }
        let (signed, given) = text_of_it.rsplit_once('.')?;
        let (head, body) = signed.split_once('.')?;
        let head = object(head)?;
        // Nothing in it decides how it is examined, except for which of the known
        // keys of its issuer it names.
        if head.contains_key("crit") || head.contains_key("b64") {
            return None;
        }
        Some(Self {
            algorithm: text(&head, "alg").to_owned(),
            key: text(&head, "kid").to_owned(),
            body: object(body)?,
            signed,
            signature: URL_SAFE_NO_PAD.decode(given).ok()?,
        })
    }

    /// Who claims to have made it. Only good for finding the keys.
    pub fn issuer(&self) -> &str {
        text(&self.body, "iss")
    }

    /// Whether the issuer has a key of this name.
    pub fn known(&self, keys: &Keys) -> bool {
        keys.0.iter().any(|key| key.name == self.key)
    }

    /// What it says, if one of these keys signed it, for this recipient and now.
    pub fn examine(&self, keys: &Keys, audience: &str, now: i64) -> Option<Claims> {
        let mut fitting = keys.0.iter().filter(|key| key.name == self.key);
        let key = fitting.next()?;
        // Two keys of the same name: nobody knows which one is meant.
        if fitting.next().is_some() || !key.verifies(self) {
            return None;
        }
        let only = match self.body.get("aud")? {
            Value::String(one) => one == audience,
            Value::Array(all) => matches!(all.as_slice(), [Value::String(one)] if one == audience),
            _ => false,
        };
        let time = |name: &str| self.body.get(name).and_then(Value::as_i64);
        let (issued, expires) = (time("iat")?, time("exp")?);
        let not_before = match self.body.get("nbf") {
            None => issued,
            Some(_) => time("nbf")?,
        };
        let latest = now.checked_add(TOLERANCE)?;
        let oldest = now.checked_sub(MAX_AGE)?;
        let early = now.checked_sub(TOLERANCE)?;
        if !only || issued > latest || not_before > latest || expires <= early || issued < oldest {
            return None;
        }
        let word = |name: &str| match self.body.get(name) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        Some(Claims {
            issuer: word("iss"),
            repository: word("repository"),
            repository_id: word("repository_id"),
            owner_id: word("repository_owner_id"),
            workflow: word("workflow_ref"),
            reference: word("ref"),
            environment: word("environment"),
            commit: word("sha"),
            event: word("event_name"),
            runner: word("runner_environment"),
            run: word("run_id"),
        })
    }
}

#[derive(Debug)]
enum Material {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    Ed25519(Vec<u8>),
}

#[derive(Debug)]
struct PublicKey {
    name: String,
    material: Material,
}

impl PublicKey {
    /// The kind of key decides about the procedure, never the statement.
    fn verifies(&self, statement: &Statement<'_>) -> bool {
        let (message, given) = (statement.signed.as_bytes(), statement.signature.as_slice());
        match (&self.material, statement.algorithm.as_str()) {
            (Material::Rsa { n, e }, "RS256") => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, given)
                .is_ok(),
            (Material::P256(point), "ES256") => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, given)
                    .is_ok()
            }
            (Material::Ed25519(key), "EdDSA" | "Ed25519") => {
                UnparsedPublicKey::new(&signature::ED25519, key)
                    .verify(message, given)
                    .is_ok()
            }
            _ => false,
        }
    }
}

/// The public keys of an issuer (JWKS).
#[derive(Debug, Default)]
pub struct Keys(Vec<PublicKey>);

impl Keys {
    /// Keys that cannot be used are left out, for example for encryption.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let all: Value = serde_json::from_slice(bytes).ok()?;
        let all = all.get("keys")?.as_array()?;
        let usable = all.iter().take(MAX_KEYS).filter_map(|key| {
            let key = key.as_object()?;
            let name = text(key, "kid");
            let part = |name: &str| URL_SAFE_NO_PAD.decode(text(key, name)).ok();
            let used = key.get("use").is_none_or(|used| used == "sig");
            let fits = |algorithm: &str| {
                let own = text(key, "alg");
                own.is_empty() || own == algorithm
            };
            let material = match (text(key, "kty"), text(key, "crv")) {
                ("RSA", _) if fits("RS256") => Material::Rsa {
                    n: part("n")?,
                    e: part("e")?,
                },
                ("EC", "P-256") if fits("ES256") => {
                    let (x, y) = (part("x")?, part("y")?);
                    let sound = x.len() == 32 && y.len() == 32;
                    Material::P256([&[4u8], x.as_slice(), &y].concat()).take_if(sound)?
                }
                ("OKP", "Ed25519") if fits("EdDSA") || fits("Ed25519") => {
                    Material::Ed25519(part("x")?)
                }
                _ => return None,
            };
            (used && !name.is_empty()).then(|| PublicKey {
                name: name.to_owned(),
                material,
            })
        });
        Some(Self(usable.collect()))
    }
}

impl Material {
    fn take_if(self, sound: bool) -> Option<Self> {
        sound.then_some(self)
    }
}

/// The file of a workflow in `OWNER/NAME/PATH@REF`, with or without a server.
fn path_of(workflow: &str) -> Option<&str> {
    let rest = match workflow.split_once("://") {
        Some((_, rest)) => rest.split_once('/')?.1,
        None => workflow,
    };
    let (file, _) = rest.split_once('@')?;
    let mut parts = file.splitn(3, '/');
    let (_, _) = (parts.next()?, parts.next()?);
    parts.next()
}

/// Whether what a server or a certificate says fits an identity. Everything that
/// an identity names has to be there and equal, nothing is taken for granted.
pub fn fits(identity: &Identity, claims: &Claims) -> bool {
    let same = |wanted: &str, found: &str| !wanted.is_empty() && wanted == found;
    let place = identity.environment.is_empty() || identity.environment == claims.environment;
    // Only GitHub says on whose machine something ran.
    let machine =
        identity.kind != GITHUB || identity.self_hosted || claims.runner == "github-hosted";
    !identity.removed
        && same(&identity.issuer, &claims.issuer)
        && same(&identity.repository_id, &claims.repository_id)
        && same(&identity.owner_id, &claims.owner_id)
        && path_of(&claims.workflow).is_some_and(|path| same(&identity.workflow, path))
        && crate::import::matches(&identity.reference, &claims.reference)
        && place
        && machine
        // Anybody can ask to have something merged.
        && !claims.event.is_empty()
        && !claims.event.starts_with("pull_request")
}

fn number(text: &str) -> bool {
    !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit())
}

/// Whether it makes sense to have an identity like this.
pub fn check(identity: &Identity) -> Result<(), String> {
    if !crate::token::plain(&identity.name) {
        return Err(t!("token-bad-name"));
    }
    if !number(&identity.repository_id) || !number(&identity.owner_id) {
        return Err(t!("identity-bad-number"));
    }
    let word = |text: &str| {
        text.len() <= 200
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-+/@ ".contains(c))
    };
    let workflow = &identity.workflow;
    let file = std::path::Path::new(workflow);
    let kind = |end: &str| file.extension().is_some_and(|e| e == end);
    if !word(workflow)
        || workflow.contains("..")
        || workflow.contains('@')
        || workflow.starts_with('/')
        || !(kind("yml") || kind("yaml"))
    {
        return Err(t!("identity-bad-workflow"));
    }
    // Every branch and every tag at once: that is nothing anybody decided.
    let reference = identity.reference.strip_prefix("refs/");
    let sound = |rest: &str| {
        (rest.starts_with("tags/") || rest.starts_with("heads/")) && word(&rest.replace('*', ""))
    };
    if !reference.is_some_and(sound) {
        return Err(t!("identity-bad-reference"));
    }
    if !word(&identity.environment) || (identity.kind != GITHUB && !identity.environment.is_empty())
    {
        return Err(t!("identity-bad-environment"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::similar_names, clippy::type_complexity)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const NOW: i64 = 1_800_000_010;
    const HERE: &str = "https://packages.example.com";

    fn identity() -> Identity {
        Identity {
            name: "ci".into(),
            kind: GITHUB.into(),
            issuer: GITHUB_ISSUER.into(),
            repository: "someone/demo".into(),
            repository_id: "12".into(),
            owner_id: "34".into(),
            workflow: ".github/workflows/release.yml".into(),
            reference: "refs/tags/v*".into(),
            ..Identity::default()
        }
    }

    fn body() -> Value {
        json!({
            "iss": GITHUB_ISSUER, "aud": HERE,
            "iat": 1_800_000_000, "nbf": 1_800_000_000, "exp": 1_800_000_300,
            "repository": "someone/demo", "repository_id": "12",
            "repository_owner_id": "34",
            "workflow_ref": "someone/demo/.github/workflows/release.yml@refs/tags/v1",
            "ref": "refs/tags/v1", "sha": "abc", "event_name": "push",
            "runner_environment": "github-hosted", "run_id": "99",
        })
    }

    struct Signer(EcdsaKeyPair);

    impl Signer {
        fn new() -> Self {
            let random = SystemRandom::new();
            let way = &ECDSA_P256_SHA256_FIXED_SIGNING;
            let key = EcdsaKeyPair::generate_pkcs8(way, &random).unwrap();
            Self(EcdsaKeyPair::from_pkcs8(way, key.as_ref(), &random).unwrap())
        }

        fn key(&self, name: &str) -> Value {
            let point = self.0.public_key().as_ref();
            json!({
                "kty": "EC", "crv": "P-256", "kid": name, "use": "sig", "alg": "ES256",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..]),
            })
        }

        fn sign_with(&self, head: &Value, body: &Value) -> String {
            let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
            let signed = format!("{}.{}", part(head), part(body));
            let random = SystemRandom::new();
            let given = self.0.sign(&random, signed.as_bytes()).unwrap();
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(given.as_ref()))
        }

        fn sign(&self, body: &Value) -> String {
            self.sign_with(&json!({"alg": "ES256", "kid": "one"}), body)
        }
    }

    fn keys(all: &[Value]) -> Keys {
        Keys::parse(json!({ "keys": all }).to_string().as_bytes()).unwrap()
    }

    fn says(text: &str, keys: &Keys) -> Option<Claims> {
        Statement::parse(text)?.examine(keys, HERE, NOW)
    }

    /// Made with another program, so that not both sides have the same mistake.
    #[test]
    fn what_openssl_signed_is_understood() {
        let data: Value =
            serde_json::from_str(include_str!("../tests/data/statement.json")).unwrap();
        let parts = data["statement"].as_array().unwrap();
        let parts: Vec<&str> = parts.iter().map(|part| part.as_str().unwrap()).collect();
        let token = parts.join(".");
        let key = json!({
            "kty": "RSA", "kid": "one", "use": "sig", "alg": "RS256",
            "n": data["n"], "e": data["e"], "x5c": ["ignored"],
        });
        let claims = says(&token, &keys(std::slice::from_ref(&key))).unwrap();
        assert!(fits(&identity(), &claims), "{claims:?}");
        assert_eq!((claims.run.as_str(), claims.commit.as_str()), ("99", "abc"));
        // The same signature, but the statement claims to be made in another way.
        let good = keys(std::slice::from_ref(&key));
        for algorithm in ["none", "HS256", "PS256", "ES256", "rs256", ""] {
            let mut statement = Statement::parse(&token).unwrap();
            statement.algorithm = algorithm.to_owned();
            assert!(statement.examine(&good, HERE, NOW).is_none(), "{algorithm}");
        }
        // The public key is no secret: whoever uses it as one gets nowhere.
        let modulus = URL_SAFE_NO_PAD.decode(data["n"].as_str().unwrap()).unwrap();
        let head = URL_SAFE_NO_PAD.encode("{\"alg\":\"HS256\",\"kid\":\"one\"}");
        let signed = format!("{head}.{}", parts[1]);
        let hmac = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &modulus);
        let given = ring::hmac::sign(&hmac, signed.as_bytes());
        let forged = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(given.as_ref()));
        assert!(says(&forged, &keys(std::slice::from_ref(&key))).is_none());
        for (field, value) in [
            ("use", "enc"),
            ("alg", "RS512"),
            ("alg", "HS256"),
            ("kid", ""),
        ] {
            let mut other = key.clone();
            other[field] = json!(value);
            assert!(says(&token, &keys(&[other])).is_none(), "{field} {value}");
        }
    }

    #[test]
    fn only_the_kind_of_the_key_decides_how_something_is_examined() {
        let signer = Signer::new();
        let good = keys(&[signer.key("one")]);
        assert!(says(&signer.sign(&body()), &good).is_some());
        for head in [
            json!({"alg": "none", "kid": "one"}),
            json!({"alg": "None", "kid": "one"}),
            json!({"alg": "HS256", "kid": "one"}),
            json!({"alg": "RS256", "kid": "one"}),
            json!({"alg": "EdDSA", "kid": "one"}),
            json!({"alg": "es256", "kid": "one"}),
            json!({"kid": "one"}),
            json!({"alg": "ES256"}),
            json!({"alg": "ES256", "kid": ""}),
            json!({"alg": "ES256", "kid": "two"}),
            json!({"alg": "ES256", "kid": "one", "crit": ["x"]}),
            json!({"alg": "ES256", "kid": "one", "b64": false}),
        ] {
            assert!(
                says(&signer.sign_with(&head, &body()), &good).is_none(),
                "{head}"
            );
        }
        // A key that comes along is nobody's key.
        let stranger = Signer::new();
        let head = json!({
            "alg": "ES256", "kid": "one", "jwk": stranger.key("one"),
            "jku": "https://example.com/keys", "x5u": "https://example.com/key",
        });
        assert!(says(&stranger.sign_with(&head, &body()), &good).is_none());
        let twice = keys(&[signer.key("one"), stranger.key("one")]);
        assert!(says(&signer.sign(&body()), &twice).is_none());
        let both = keys(&[stranger.key("two"), signer.key("one")]);
        assert!(says(&signer.sign(&body()), &both).is_some());
        // Without a signature, with a foreign one, and with a changed text.
        let text = signer.sign(&body());
        let (signed, given) = text.rsplit_once('.').unwrap();
        let (_, other) = Signer::new()
            .sign(&body())
            .rsplit_once('.')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .unwrap();
        for bad in [
            format!("{signed}."),
            format!("{signed}.{other}"),
            format!("{text}="),
            format!("{text}."),
            format!("{text}.x"),
            format!(" {text}"),
            text.replacen('.', "..", 1),
            format!("{signed}x.{given}"),
            signed.to_owned(),
            "x".repeat(MAX_TOKEN + 1),
        ] {
            assert!(says(&bad, &good).is_none(), "{bad}");
        }
        let long = json!({"iss": "x".repeat(MAX_TOKEN)});
        assert!(!looks_like(&signer.sign(&long)));
        assert!(!looks_like("smartspk_0000"));
    }

    #[test]
    fn ed25519_works_as_well() {
        let random = SystemRandom::new();
        let key = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let public = json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "one",
            "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        });
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let signed = format!(
            "{}.{}",
            part(&json!({"alg": "EdDSA", "kid": "one"})),
            part(&body())
        );
        let given = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).as_ref());
        let (token, keys) = (format!("{signed}.{given}"), keys(&[public]));
        assert!(says(&token, &keys).is_some());
        let mut statement = Statement::parse(&token).unwrap();
        statement.algorithm = "none".to_owned();
        assert!(statement.examine(&keys, HERE, NOW).is_none());
    }

    #[test]
    fn statements_are_for_one_recipient_and_a_short_time() {
        let signer = Signer::new();
        let good = keys(&[signer.key("one")]);
        let with = |name: &str, value: Value| {
            let mut body = body();
            body[name] = value;
            says(&signer.sign(&body), &good).is_some()
        };
        assert!(with("aud", json!([HERE])));
        for other in [
            json!("https://packages.example.com/"),
            json!("https://evil.example.com"),
            json!(""),
            json!([]),
            json!([HERE, "https://evil.example.com"]),
            json!({"x": HERE}),
            json!(null),
        ] {
            assert!(!with("aud", other.clone()), "{other}");
        }
        for (name, value, accepted) in [
            ("exp", json!(NOW - 59), true),
            ("exp", json!(NOW - 60), false),
            ("exp", json!(i64::MAX), true),
            ("exp", json!("1800000300"), false),
            ("exp", json!(1.8e300), false),
            ("nbf", json!(NOW + 60), true),
            ("nbf", json!(NOW + 61), false),
            ("nbf", json!("x"), false),
            ("iat", json!(NOW + 60), true),
            ("iat", json!(NOW + 61), false),
            ("iat", json!(NOW - MAX_AGE), true),
            ("iat", json!(NOW - MAX_AGE - 1), false),
            ("iat", json!(i64::MIN), false),
        ] {
            assert_eq!(with(name, value.clone()), accepted, "{name} {value}");
        }
        for missing in ["aud", "exp", "iat"] {
            let mut body = body();
            body.as_object_mut().unwrap().remove(missing);
            assert!(says(&signer.sign(&body), &good).is_none(), "{missing}");
        }
        let mut body = body();
        body.as_object_mut().unwrap().remove("nbf");
        assert!(says(&signer.sign(&body), &good).is_some());
    }

    #[test]
    fn everything_that_an_identity_names_has_to_be_the_same() {
        let signer = Signer::new();
        let good = keys(&[signer.key("one")]);
        let claims = says(&signer.sign(&body()), &good).unwrap();
        assert!(fits(&identity(), &claims));
        let changes: [(&str, &dyn Fn(&mut Claims)); 17] = [
            ("issuer", &|c| c.issuer = "https://example.com".into()),
            ("no issuer", &|c| c.issuer.clear()),
            ("repository", &|c| c.repository_id = "13".into()),
            ("no repository", &|c| c.repository_id.clear()),
            ("owner", &|c| c.owner_id = "35".into()),
            ("no owner", &|c| c.owner_id.clear()),
            ("workflow", &|c| {
                c.workflow = c.workflow.replace("release", "test");
            }),
            ("longer", &|c| {
                c.workflow = c.workflow.replace(".yml", ".yml/x.yml");
            }),
            ("elsewhere", &|c| c.workflow = format!("x/{}", c.workflow)),
            ("no ref", &|c| {
                c.workflow = "someone/demo/.github/workflows/release.yml".into();
            }),
            ("no workflow", &|c| c.workflow.clear()),
            ("branch", &|c| c.reference = "refs/heads/v1".into()),
            ("other tag", &|c| c.reference = "refs/tags/x1".into()),
            ("no reference", &|c| c.reference.clear()),
            ("event", &|c| c.event = "pull_request".into()),
            ("target", &|c| c.event = "pull_request_target".into()),
            ("no event", &|c| c.event.clear()),
        ];
        for (what, change) in changes {
            let mut other = claims.clone();
            change(&mut other);
            assert!(!fits(&identity(), &other), "{what}");
        }
        for runner in ["self-hosted", ""] {
            let other = Claims {
                runner: runner.into(),
                ..claims.clone()
            };
            assert!(!fits(&identity(), &other), "{runner}");
            let own = Identity {
                self_hosted: true,
                ..identity()
            };
            assert!(fits(&own, &other));
            let forgejo = Identity {
                kind: FORGEJO.into(),
                ..identity()
            };
            assert!(fits(&forgejo, &other));
        }
        let place = Identity {
            environment: "release".into(),
            ..identity()
        };
        assert!(!fits(&place, &claims));
        let mut there = Claims {
            environment: "release".into(),
            ..claims.clone()
        };
        assert!(fits(&place, &there) && fits(&identity(), &there));
        there.environment = "Release".into();
        assert!(!fits(&place, &there));
        assert!(!fits(
            &Identity {
                removed: true,
                ..identity()
            },
            &claims
        ));
        // Numbers may come as numbers, and renaming changes nothing.
        let mut body = body();
        body["repository_id"] = json!(12);
        body["repository"] = json!("other/name");
        body["workflow_ref"] = json!("other/name/.github/workflows/release.yml@refs/tags/v1");
        let renamed = says(&signer.sign(&body), &good).unwrap();
        assert!(fits(&identity(), &renamed));
        for field in 0..4 {
            let (mut one, mut empty) = (identity(), claims.clone());
            match field {
                0 => (one.issuer, empty.issuer) = Default::default(),
                1 => (one.repository_id, empty.repository_id) = Default::default(),
                2 => (one.owner_id, empty.owner_id) = Default::default(),
                _ => {
                    one.workflow.clear();
                    empty.workflow = "someone/demo/@refs/tags/v1".into();
                }
            }
            assert!(!fits(&one, &empty), "{field}");
        }
        // An empty identity fits nothing, not even an empty statement.
        assert!(!fits(&Identity::default(), &Claims::default()));
    }

    #[test]
    fn a_real_attestation_fits_only_its_own_identity() {
        let workflow = "https://github.com/SoulInfernoDE/smartspk/.github/workflows/release.yml@refs/tags/v0.6.0";
        assert_eq!(path_of(workflow), Some(".github/workflows/release.yml"));
        for bad in ["", "a", "a/b", "a/b@c", "https://x", "https://x/a/b@c"] {
            assert_eq!(path_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn identities_have_to_make_sense() {
        assert!(check(&identity()).is_ok());
        let with = |change: &dyn Fn(&mut Identity)| {
            let mut one = identity();
            change(&mut one);
            check(&one).is_ok()
        };
        let long = "x".repeat(300);
        let long = long.as_str();
        for bad in ["", "a b", "../x", "ä"] {
            assert!(!with(&|i| i.name = bad.into()), "{bad}");
        }
        for bad in ["", "x", "-1", "1 ", "123456789012345678901", "٣"] {
            assert!(!with(&|i| i.repository_id = bad.into()), "{bad}");
            assert!(!with(&|i| i.owner_id = bad.into()), "{bad}");
        }
        for bad in [
            "",
            "release",
            "/release.yml",
            "../a.yml",
            "a.yml@x",
            "a@b/x.yml",
            "*.yml",
            long,
        ] {
            assert!(!with(&|i| i.workflow = bad.into()), "{bad}");
        }
        assert!(with(&|i| i.workflow = ".forgejo/workflows/a.yaml".into()));
        for bad in [
            "",
            "*",
            "refs/*",
            "refs/pull/1/merge",
            "main",
            "v1",
            "refs/tags/ä",
            long,
        ] {
            assert!(!with(&|i| i.reference = bad.into()), "{bad}");
        }
        assert!(with(&|i| i.reference = "refs/heads/main".into()));
        assert!(with(&|i| i.reference = "refs/tags/*".into()));
        assert!(with(&|i| i.environment = "release".into()));
        assert!(!with(&|i| i.environment = "a;b".into()));
        assert!(!with(&|i| {
            i.kind = FORGEJO.into();
            i.environment = "release".into();
        }));
    }
}
