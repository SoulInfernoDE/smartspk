//! Attestations: signed statements of a CI about what it built and from what. They
//! are examined in a process of their own that has neither files nor network,
//! because they come from strangers and consist of certificates and signatures in
//! several nested formats. What they say is compared with an identity elsewhere.

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use serde::{Deserialize, Serialize};
use sigstore_verify::crypto::{
    CryptoProvider, Error as CryptoError, HashContext, Result as CryptoResult, SigningScheme,
    install_default_provider,
};
use sigstore_verify::trust_root::{
    SIGSTORE_GITHUB_TRUSTED_ROOT, SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot,
};
use sigstore_verify::types::{Bundle, HashAlgorithm, Sha256Hash, SignatureContent};
use sigstore_verify::{VerificationPolicy, Verifier};

use crate::{check, sandbox, t};

/// Attestations are a few kilobytes. Nobody needs more.
pub const MAX_BUNDLE: usize = 256 * 1024;
const MAX_ROOTS: usize = 1024 * 1024;
const MAX_INPUT: u64 = 2 * 1024 * 1024;
const MAX_ANSWER: u64 = 64 * 1024;
const PATIENCE: Duration = Duration::from_secs(20);
const PAYLOAD: &str = "application/vnd.in-toto+json";
/// What is asked for: where something comes from, and nothing else.
const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

/// What a signed statement says, after everything about it was examined.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub issuer: String,
    pub repository: String,
    pub repository_id: String,
    pub owner_id: String,
    /// `https://github.com/OWNER/NAME/.github/workflows/FILE@REF`
    pub workflow: String,
    pub reference: String,
    pub environment: String,
    pub commit: String,
    pub event: String,
    pub runner: String,
    pub run: String,
}

#[derive(Serialize, Deserialize)]
struct Question {
    sha256: String,
    bundle: String,
    /// Instead of the roots of trust that are built in.
    roots: Option<String>,
}

#[derive(Serialize, Deserialize)]
enum Answer {
    Good(Box<Claims>),
    Bad(String),
}

/// Verification with ring, which is in this program anyway.
#[derive(Debug)]
struct Ring;

struct Digest(ring::digest::Context);

impl HashContext for Digest {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finish().as_ref().to_vec()
    }
}

impl CryptoProvider for Ring {
    fn hash(&self, algorithm: HashAlgorithm) -> CryptoResult<Box<dyn HashContext>> {
        let algorithm = match algorithm {
            HashAlgorithm::Sha2256 => &ring::digest::SHA256,
            HashAlgorithm::Sha2384 => &ring::digest::SHA384,
            HashAlgorithm::Sha2512 => &ring::digest::SHA512,
            other => return Err(CryptoError::UnsupportedAlgorithm(other.to_string())),
        };
        Ok(Box::new(Digest(ring::digest::Context::new(algorithm))))
    }

    fn verify_raw(
        &self,
        scheme: SigningScheme,
        key: &[u8],
        data: &[u8],
        given: &[u8],
    ) -> CryptoResult<()> {
        let algorithm: &'static dyn VerificationAlgorithm = match scheme {
            SigningScheme::EcdsaP256Sha256 => &signature::ECDSA_P256_SHA256_ASN1,
            SigningScheme::EcdsaP256Sha384 => &signature::ECDSA_P256_SHA384_ASN1,
            SigningScheme::EcdsaP384Sha256 => &signature::ECDSA_P384_SHA256_ASN1,
            SigningScheme::EcdsaP384Sha384 => &signature::ECDSA_P384_SHA384_ASN1,
            SigningScheme::Ed25519 => &signature::ED25519,
            SigningScheme::RsaPssSha256 => &signature::RSA_PSS_2048_8192_SHA256,
            SigningScheme::RsaPssSha384 => &signature::RSA_PSS_2048_8192_SHA384,
            SigningScheme::RsaPssSha512 => &signature::RSA_PSS_2048_8192_SHA512,
            SigningScheme::RsaPkcs1Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            SigningScheme::RsaPkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            SigningScheme::RsaPkcs1Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            other => return Err(CryptoError::UnsupportedAlgorithm(other.name().to_owned())),
        };
        UnparsedPublicKey::new(algorithm, key)
            .verify(data, given)
            .map_err(|_| CryptoError::Verification(scheme.name().to_owned()))
    }

    /// Statements about a file are signed as they are, never as a digest alone.
    fn verify_prehashed(
        &self,
        scheme: SigningScheme,
        _key: &[u8],
        _digest: &[u8],
        _given: &[u8],
    ) -> CryptoResult<()> {
        Err(CryptoError::UnsupportedAlgorithm(scheme.name().to_owned()))
    }
}

fn examine(question: &Question) -> Result<Claims, String> {
    // Whoever was first put the same one there.
    let _ = install_default_provider(&Ring);
    let bundle = Bundle::from_json(&question.bundle).map_err(|e| e.to_string())?;
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Err("no DSSE envelope".into());
    };
    if envelope.payload_type != PAYLOAD {
        return Err("no in-toto statement".into());
    }
    let digest = Sha256Hash::from_hex(&question.sha256).map_err(|e| e.to_string())?;
    let load = |text: &str| -> Result<Verifier, String> {
        let root = TrustedRoot::from_json(text).map_err(|e| e.to_string())?;
        Verifier::new(&root).map_err(|e| e.to_string())
    };
    let strict = VerificationPolicy::any_identity();
    let result = if let Some(roots) = &question.roots {
        load(roots)?.verify(digest, &bundle, &strict)
    } else {
        let public = load(SIGSTORE_PRODUCTION_TRUSTED_ROOT)?.verify(digest, &bundle, &strict);
        match public {
            Ok(result) => Ok(result),
            // Private repositories: GitHub signs with its own authority and its own
            // clock, and there is no public log. The chain and the time count.
            Err(error) => load(SIGSTORE_GITHUB_TRUSTED_ROOT)?
                .verify(
                    digest,
                    &bundle,
                    &VerificationPolicy::any_identity()
                        .skip_sct()
                        .skip_tlog_unsafe(),
                )
                .map_err(|_| error),
        }
    };
    let result = result.map_err(|e| e.to_string())?;
    // A policy that skips something never gets here by accident.
    if !result.certificate_verified() || result.verified_timestamps().is_empty() {
        return Err("the certificate was not examined".into());
    }
    let statement: serde_json::Value =
        serde_json::from_slice(envelope.payload.as_bytes()).map_err(|e| e.to_string())?;
    if statement
        .get("predicateType")
        .and_then(|kind| kind.as_str())
        != Some(PROVENANCE)
    {
        return Err("not a statement about provenance".into());
    }
    let certificate = result.certificate().ok_or("no certificate")?;
    let ci = &certificate.ci_claims;
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let claims = Claims {
        issuer: text(&certificate.issuer),
        repository: text(&ci.source_repository_uri),
        repository_id: text(&ci.source_repository_identifier),
        owner_id: text(&ci.source_repository_owner_identifier),
        workflow: text(&ci.build_config_uri),
        reference: text(&ci.source_repository_ref),
        environment: text(&ci.deployment_environment),
        commit: text(&ci.source_repository_digest),
        event: text(&ci.build_trigger),
        runner: text(&ci.runner_environment),
        run: text(&ci.run_invocation_uri),
    };
    Ok(claims)
}

/// Single statements in a text: one, or one in every line. Nobody needs many.
pub fn bundles(text: &str) -> Vec<String> {
    if serde_json::from_str::<serde_json::Value>(text).is_ok() {
        return vec![text.to_owned()];
    }
    let lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    lines.take(10).map(str::to_owned).collect()
}

/// Runs in the process: examines what comes over standard input.
pub fn run() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    check::name_process(c"nasdepot-vouch");
    check::limit(0);
    sandbox::enter_check();
    let mut text = String::new();
    let stdin = std::io::stdin().lock();
    let answer = match stdin.take(MAX_INPUT).read_to_string(&mut text) {
        Ok(_) => match serde_json::from_str::<Question>(&text) {
            Ok(question) => {
                examine(&question).map_or_else(Answer::Bad, |claims| Answer::Good(Box::new(claims)))
            }
            Err(_) => return ExitCode::FAILURE,
        },
        Err(_) => return ExitCode::FAILURE,
    };
    let Ok(answer) = serde_json::to_vec(&answer) else {
        return ExitCode::FAILURE;
    };
    let mut out = std::io::stdout().lock();
    match out.write_all(&answer).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// What an attestation says about the file with this checksum, if it is genuine.
pub fn claims(
    program: &Path,
    sha256: &str,
    bundle: &str,
    roots: Option<&str>,
) -> Result<Claims, String> {
    let broken = || t!("vouch-failed", error = "–");
    if bundle.len() > MAX_BUNDLE || roots.is_some_and(|roots| roots.len() > MAX_ROOTS) {
        return Err(t!("vouch-too-large"));
    }
    let question = Question {
        sha256: sha256.to_owned(),
        bundle: bundle.to_owned(),
        roots: roots.map(str::to_owned),
    };
    let question = serde_json::to_vec(&question).map_err(|_| broken())?;
    let mut command = Command::new(program);
    std::os::unix::process::CommandExt::arg0(&mut command, "nasdepot");
    let mut child = command
        .arg("vouch")
        .env_clear()
        .stdin(Stdio::piped())
        // Nothing may be opened here, not even /dev/null: the file sandbox of the
        // keeper forbids it. The process says nothing on its own.
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| crate::config::explain(program, &error))?;
    let input = child.stdin.take();
    let writer = std::thread::spawn(move || input.map(|mut input| input.write_all(&question)));
    let answer = check::answer(&mut child, PATIENCE, MAX_ANSWER);
    let _ = writer.join();
    let answer = answer.and_then(|bytes| serde_json::from_slice(&bytes).ok());
    match answer {
        Some(Answer::Good(claims)) => Ok(*claims),
        Some(Answer::Bad(error)) => {
            let error = spk_format::printable(&error);
            Err(t!("vouch-failed", error = error))
        }
        None => Err(broken()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// A real one: what GitHub said about a file of release 0.6.0.
    const REAL: &str = include_str!("../tests/data/attestation.json");
    const SHA: &str = "4310ddb541185e5288f69f011f16cf493be76ab5d5ff0b9f99b598c004c0708f";

    fn question(bundle: &str, sha256: &str) -> Question {
        Question {
            sha256: sha256.to_owned(),
            bundle: bundle.to_owned(),
            roots: None,
        }
    }

    #[test]
    fn a_real_attestation_says_where_a_file_comes_from() {
        let claims = examine(&question(REAL, SHA)).unwrap();
        assert_eq!(
            claims,
            Claims {
                issuer: "https://token.actions.githubusercontent.com".into(),
                repository: "https://github.com/SoulInfernoDE/smartspk".into(),
                repository_id: "1476145448".into(),
                owner_id: "3682343".into(),
                workflow: "https://github.com/SoulInfernoDE/smartspk/.github/workflows/release.yml@refs/tags/v0.6.0".into(),
                reference: "refs/tags/v0.6.0".into(),
                environment: String::new(),
                commit: "e9f1244d3cd4e065c26980b9f0544333e5ca8d69".into(),
                event: "push".into(),
                runner: "github-hosted".into(),
                run: "https://github.com/SoulInfernoDE/smartspk/actions/runs/46504031714/attempts/1".into(),
            }
        );
    }

    #[test]
    fn whatever_is_changed_is_noticed() {
        let refused = |what: &str, bundle: &str, sha256: &str| {
            assert!(examine(&question(bundle, sha256)).is_err(), "{what}");
        };
        // Another file, and a checksum that is none.
        refused("other file", REAL, &SHA.replace('4', "5"));
        refused("no checksum", REAL, "x");
        refused("no bundle", "{}", SHA);
        // One character in every text that is signed or signs.
        let paths = [
            "/dsseEnvelope/payload",
            "/dsseEnvelope/payloadType",
            "/dsseEnvelope/signatures/0/sig",
            "/verificationMaterial/certificate/rawBytes",
            "/verificationMaterial/tlogEntries/0/canonicalizedBody",
            "/verificationMaterial/tlogEntries/0/inclusionPromise/signedEntryTimestamp",
            "/verificationMaterial/tlogEntries/0/integratedTime",
            "/verificationMaterial/tlogEntries/0/logId/keyId",
            "/verificationMaterial/tlogEntries/0/inclusionProof/checkpoint/envelope",
            "/verificationMaterial/tlogEntries/0/inclusionProof/rootHash",
            "/verificationMaterial/tlogEntries/0/inclusionProof/hashes/0",
        ];
        for path in paths {
            let real: Value = serde_json::from_str(REAL).unwrap();
            let text = real.pointer(path).unwrap().as_str().unwrap().to_owned();
            // The name of who signs is only a label, and no part of what is signed.
            let label = text
                .rfind("— ")
                .map(|start| start..text.rfind(' ').unwrap());
            let step = if text.len() < 400 { 1 } else { 97 };
            for at in (0..text.len()).step_by(step) {
                let hidden = label.as_ref().is_some_and(|label| label.contains(&at));
                if hidden || !text.is_char_boundary(at) || text.as_bytes()[at] >= 128 {
                    continue;
                }
                let mut bytes = text.clone().into_bytes();
                bytes[at] = if bytes[at] == b'1' { b'2' } else { b'1' };
                let mut changed = real.clone();
                *changed.pointer_mut(path).unwrap() =
                    Value::from(String::from_utf8(bytes).unwrap());
                refused(path, &changed.to_string(), SHA);
            }
        }
        // Parts that are missing.
        for path in [
            "/verificationMaterial/tlogEntries",
            "/dsseEnvelope/signatures",
            "/verificationMaterial/tlogEntries/0/inclusionProof/hashes",
        ] {
            let mut changed: Value = serde_json::from_str(REAL).unwrap();
            *changed.pointer_mut(path).unwrap() = Value::Array(Vec::new());
            refused(path, &changed.to_string(), SHA);
        }
        for (path, key) in [
            ("/verificationMaterial", "tlogEntries"),
            ("/verificationMaterial", "certificate"),
            ("/verificationMaterial/tlogEntries/0", "inclusionProof"),
            ("/verificationMaterial/tlogEntries/0", "inclusionPromise"),
            ("/verificationMaterial/tlogEntries/0", "integratedTime"),
        ] {
            let mut changed: Value = serde_json::from_str(REAL).unwrap();
            let part = changed.pointer_mut(path).unwrap().as_object_mut().unwrap();
            part.remove(key).unwrap();
            refused(key, &changed.to_string(), SHA);
        }
        // Good, but for another authority.
        let mut other = question(REAL, SHA);
        other.roots = Some(SIGSTORE_GITHUB_TRUSTED_ROOT.to_owned());
        assert!(examine(&other).is_err());
        other.roots = Some("{}".to_owned());
        assert!(examine(&other).is_err());
        other.roots = Some(SIGSTORE_PRODUCTION_TRUSTED_ROOT.to_owned());
        assert!(examine(&other).is_ok());
    }

    /// Genuine, signed by GitHub's own authority without a public log, and something
    /// else than a statement about where a file was built.
    #[test]
    fn other_statements_prove_nothing() {
        let other = include_str!("../tests/data/release.json");
        let sha = "76f1fe8593bf227cca2c089e3c16dc95014a8d3e89c5dd220530469ca043c428";
        let refused = examine(&question(other, sha)).unwrap_err();
        assert_eq!(refused, "not a statement about provenance");
        // Only that authority may do without the public log.
        let mut strict = question(other, sha);
        strict.roots = Some(SIGSTORE_GITHUB_TRUSTED_ROOT.to_owned());
        assert_ne!(examine(&strict).unwrap_err(), refused);
        strict.roots = Some(SIGSTORE_PRODUCTION_TRUSTED_ROOT.to_owned());
        assert_ne!(examine(&strict).unwrap_err(), refused);
    }

    #[test]
    fn a_process_that_lies_or_hangs_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        for script in [
            "exit 0",
            "echo nonsense",
            "echo '{\"Good\":{}}'",
            "kill -9 $$",
            "exec yes",
        ] {
            let program = check::tests::impostor(dir.path(), script);
            assert!(claims(&program, SHA, REAL, None).is_err(), "{script}");
        }
        let answer = serde_json::json!({ "Good": Claims::default() });
        std::fs::write(dir.path().join("answer"), answer.to_string()).unwrap();
        let script = format!("cat > /dev/null; cat {}/answer", dir.path().display());
        let program = check::tests::impostor(dir.path(), &script);
        assert!(claims(&program, SHA, REAL, None).is_ok());
        let long = "x".repeat(MAX_BUNDLE + 1);
        assert!(claims(&program, SHA, &long, None).is_err());
        let long = "x".repeat(MAX_ROOTS + 1);
        assert!(claims(&program, SHA, REAL, Some(&long)).is_err());
    }
}
