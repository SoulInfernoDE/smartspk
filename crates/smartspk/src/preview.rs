//! What a device would be offered, and why not the rest.

use spk_format::{Device, DeviceError, DeviceQuery, Firmware, check};

use smartspk_db::Channel;

use crate::catalog::{Catalog, Package, offered};
use crate::config::Beta;
use crate::i18n;
use crate::view::View;

/// A package and the reason why it is not offered, if it is not.
#[derive(Debug)]
pub struct Verdict<'a> {
    pub package: &'a Package,
    pub reason: Option<String>,
}

/// Builds a device from the values a person would type.
pub fn device(
    arch: &str,
    dsm: &str,
    model: Option<&str>,
    language: &str,
    beta: bool,
) -> Result<Device, DeviceError> {
    let firmware = Firmware::parse(dsm)
        .filter(|f| f.build != 0)
        .ok_or(DeviceError::Invalid("dsm"))?;
    Device::from_query(&DeviceQuery {
        arch: Some(arch.to_owned()),
        build: Some(firmware.build.to_string()),
        major: Some(firmware.major.to_string()),
        minor: Some(firmware.minor.to_string()),
        language: Some(language.to_owned()),
        unique: model.map(str::to_owned),
        package_update_channel: beta.then(|| "beta".to_owned()),
    })
}

/// A verdict for every package in the catalog.
pub fn verdicts<'a>(
    catalog: &'a Catalog,
    device: &Device,
    beta: Beta,
    language: &str,
) -> Vec<Verdict<'a>> {
    let selected = catalog.select(device, beta, &View::public(Channel::Stable));
    catalog
        .packages
        .iter()
        .map(|package| {
            let reason = if selected.iter().any(|s| std::sync::Arc::ptr_eq(s, package)) {
                None
            } else {
                Some(match check(&package.spk, device) {
                    Err(mismatch) => format!("mismatch-{}", mismatch.code()),
                    Ok(()) if !offered(package, device, beta) => "preview-beta".to_owned(),
                    Ok(()) => "preview-superseded".to_owned(),
                })
            };
            Verdict {
                package,
                reason: reason.map(|id| i18n::tr_in(language, &id, &[])),
            }
        })
        .collect()
}
