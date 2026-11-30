//! Examines a package in a process of its own. It gets the opened file and
//! nothing else: no other files, no network, limited memory and time. A package
//! that manages to crash it, or worse, gains nothing.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crate::catalog::{Outcome, Reason};
use crate::config::LimitsConfig;
use crate::record;
use crate::{catalog, sandbox};
use smartspk_db::Stamp;
use std::path::Path;

/// Memory for the process, including the program itself.
#[cfg(target_os = "linux")]
const MEMORY: u64 = 512 * 1024 * 1024;

/// Time for a package: the basis, and what a slow disk needs for the rest.
const BASIS: Duration = Duration::from_secs(60);
const BYTES_PER_SECOND: u64 = 4 * 1024 * 1024;

fn patience(size: u64) -> Duration {
    let seconds = size.checked_div(BYTES_PER_SECOND).unwrap_or_default();
    BASIS.saturating_add(Duration::from_secs(seconds))
}

/// This program, also if its file was replaced meanwhile.
pub fn this_program() -> std::path::PathBuf {
    if cfg!(target_os = "linux") {
        "/proc/self/exe".into()
    } else {
        std::env::current_exe().unwrap_or_default()
    }
}

/// The name under which a process is listed.
pub fn name_process(name: &std::ffi::CStr) {
    #[cfg(target_os = "linux")]
    let _ = rustix::thread::set_name(name);
    #[cfg(not(target_os = "linux"))]
    let _ = name;
}

/// Runs in the process: examines standard input, answers on standard output.
pub fn run(max_bytes: u64) -> ExitCode {
    // What a panic says could contain text from the package.
    std::panic::set_hook(Box::new(|_| {}));
    name_process(c"smartspk-check");
    limit(max_bytes);
    sandbox::enter_check();
    let limits = LimitsConfig {
        max_spk_bytes: max_bytes,
        ..LimitsConfig::default()
    };
    let stdin = std::io::stdin().lock();
    let reader = std::io::BufReader::with_capacity(64 * 1024, stdin);
    let name = Path::new("");
    let outcome = Outcome::of(catalog::examine(reader, name, Stamp::default(), &limits));
    let answer = record::encode(&outcome);
    let mut out = std::io::stdout().lock();
    match out.write_all(&answer).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn limit(max_bytes: u64) {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let seconds = patience(max_bytes).as_secs();
    for (resource, value) in [
        (Resource::As, MEMORY),
        (Resource::Cpu, seconds),
        (Resource::Core, 0),
        (Resource::Fsize, 0),
        (Resource::Nofile, 16),
    ] {
        let limit = Rlimit {
            current: Some(value),
            maximum: Some(value),
        };
        let _ = setrlimit(resource, limit);
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn limit(_max_bytes: u64) {}

/// Examines a file. The file must be the one `stamp` belongs to.
pub fn check(
    program: &Path,
    file: File,
    path: &Path,
    stamp: Stamp,
    limits: &LimitsConfig,
) -> Outcome {
    check_with(program, file, path, stamp, limits, patience(stamp.size))
}

fn check_with(
    program: &Path,
    file: File,
    path: &Path,
    stamp: Stamp,
    limits: &LimitsConfig,
    patience: Duration,
) -> Outcome {
    let mut command = Command::new(program);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut command, "smartspk");
    let child = command
        .args(["check", "--max-bytes", &limits.max_spk_bytes.to_string()])
        .env_clear()
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            return Outcome::Refused(Reason::Unreadable(crate::config::explain(program, &error)));
        }
    };
    let most = u64::try_from(record::MAX_BYTES).unwrap_or(u64::MAX);
    answer(&mut child, patience, most)
        .and_then(|answer| record::decode(&answer, path, stamp))
        .unwrap_or(Outcome::Refused(Reason::Crashed))
}

/// What a process says, if it ends well and in time. It is gone afterwards.
pub(crate) fn answer(
    child: &mut std::process::Child,
    patience: Duration,
    most: u64,
) -> Option<Vec<u8>> {
    let output = child.stdout.take();
    let (send, receive) = std::sync::mpsc::channel();
    // The thread ends with the process, because then the pipe is closed.
    let reader = std::thread::spawn(move || {
        let mut answer = Vec::new();
        let read = output.map(|output| output.take(most).read_to_end(&mut answer));
        let _ = send.send(matches!(read, Some(Ok(_))).then_some(answer));
    });
    let started = Instant::now();
    let answer = receive.recv_timeout(patience);
    let left = patience.saturating_sub(started.elapsed());
    let succeeded = ended(child, left.min(Duration::from_secs(5)));
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    answer.ok().flatten().filter(|_| succeeded)
}

/// Whether the process ends successfully within some time.
fn ended(child: &mut std::process::Child, patience: Duration) -> bool {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if started.elapsed() < patience => {
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => return false,
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;

    /// A program that answers like this instead of examining anything.
    pub(crate) fn impostor(dir: &Path, script: &str) -> std::path::PathBuf {
        let path = dir.join("program");
        // Written by another process: a program cannot be started while any
        // process has it open for writing, and other tests start processes.
        let mut writer = Command::new("/bin/sh")
            .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let text = format!("#!/bin/sh\n{script}\n");
        let mut input = writer.stdin.take().unwrap();
        input.write_all(text.as_bytes()).unwrap();
        drop(input);
        assert!(writer.wait().unwrap().success());
        path
    }

    #[test]
    fn a_process_that_fails_hangs_or_lies_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.spk");
        std::fs::write(&path, "x").unwrap();
        let try_with = |script: &str, patience: u64| {
            let program = impostor(dir.path(), script);
            let started = Instant::now();
            let file = File::open(&path).unwrap();
            let stamp = catalog::stamp_of(&file.metadata().unwrap());
            let patience = Duration::from_millis(patience);
            let limits = LimitsConfig::default();
            let outcome = check_with(&program, file, &path, stamp, &limits, patience);
            assert!(started.elapsed() < Duration::from_secs(8), "{script}");
            outcome
        };
        // What it would have to say.
        let outcome = try_with("echo '{\"archive\":\"truncated\"}'", 5000);
        assert!(matches!(
            outcome,
            Outcome::Refused(Reason::Archive("truncated"))
        ));
        for (script, patience) in [
            ("exit 0", 5000),
            ("echo '{\"archive\":\"truncated\"}'; exit 1", 5000),
            ("echo '{\"archive\":\"truncated\"}'; kill -9 $$", 5000),
            ("echo '{\"archive\":\"nonsense\"}'", 5000),
            ("echo nonsense", 5000),
            ("exec sleep 30", 300),
            ("echo '{\"archive\":\"truncated\"}'; exec sleep 30", 300),
            // Stopped by the amount, long before the time is over.
            ("exec yes", 30_000),
        ] {
            let outcome = try_with(script, patience);
            assert!(
                matches!(outcome, Outcome::Refused(Reason::Crashed)),
                "{script}"
            );
        }
    }
}
