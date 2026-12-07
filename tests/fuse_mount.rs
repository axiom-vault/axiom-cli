//! `axiom mount fuse` on a synthetic throwaway vault: a signal sent as soon as
//! the mount is announced unmounts cleanly, and the mount helper does not
//! inherit the password source from `--password-fd 0`. A mount that is still
//! in use is cut off by a second signal.
//!
//! Needs `/dev/fuse` and `fusermount3`; skipped where the mount cannot be made.
#![cfg(all(feature = "fuse", target_os = "linux"))]

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use axiomvault_common::VaultId;
use axiomvault_crypto::KdfParams;
use axiomvault_vault::VaultManager;

fn fusermount3() -> Option<String> {
    ["/usr/bin/fusermount3", "/bin/fusermount3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .map(str::to_owned)
}

/// A running `axiom mount fuse` on a new synthetic vault, once it has
/// announced the mount: scratch directory, child and the rest of its output.
/// `None` where the mount cannot be made.
fn mounted(tag: &str) -> Option<(PathBuf, Child, BufReader<ChildStdout>)> {
    let Some(fusermount3) = fusermount3().filter(|_| Path::new("/dev/fuse").exists()) else {
        eprintln!("skipped: /dev/fuse or fusermount3 is missing");
        return None;
    };
    let root =
        std::env::temp_dir().join(format!("axiom-fuse-mount-it-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let mount_point = root.join("mnt");
    fs::create_dir_all(&mount_point).unwrap();

    let password_file = root.join("password.txt");
    fs::write(&password_file, b"synthetic-password\n").unwrap();
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).unwrap();

    let vault_path = root.join("vault");
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        VaultManager::new()
            .create_vault(
                VaultId::unique("TestVault").unwrap(),
                b"synthetic-password".as_slice(),
                "local",
                serde_json::json!({"root": vault_path.to_string_lossy().to_string()}),
                KdfParams::interactive(),
            )
            .await
            .expect("create synthetic vault");
    });

    // Stands in for fusermount3 and records what it inherits as descriptor 0.
    let inherited = root.join("helper-stdin.log");
    let helper = root.join("fusermount3-recording");
    fs::write(
        &helper,
        format!(
            "#!/bin/sh\nreadlink /proc/$$/fd/0 >> '{}'\nexec '{fusermount3}' \"$@\"\n",
            inherited.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_axiom"))
        .args(["--password-fd", "0", "mount", "fuse", "--path"])
        .arg(&vault_path)
        .arg(&mount_point)
        .env("FUSERMOUNT_PATH", &helper)
        .stdin(fs::File::open(&password_file).unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run axiom");

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("Vault mounted at") {
        line.clear();
        if stdout.read_line(&mut line).unwrap() == 0 {
            eprintln!("skipped: this environment cannot mount: {:?}", child.wait());
            fs::remove_dir_all(&root).unwrap();
            return None;
        }
    }
    Some((root, child, stdout))
}

fn send(signal: &str, child: &Child) {
    let killed = Command::new("kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
}

/// Wait for `child` to exit, for at most `limit`.
fn exit_within(child: &mut Child, limit: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("axiom mount fuse did not stop within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn unmounts_cleanly_on(signal: &str) {
    let Some((root, mut child, mut stdout)) = mounted(signal) else {
        return;
    };
    send(signal, &child);
    let status = exit_within(&mut child, Duration::from_secs(20));
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();

    assert!(status.success(), "{status}");
    assert!(rest.contains("Unmounting"), "{rest}");
    assert_eq!(fs::read_dir(root.join("mnt")).unwrap().count(), 0);

    let inherited = fs::read_to_string(root.join("helper-stdin.log")).unwrap();
    assert!(!inherited.is_empty());
    for line in inherited.lines() {
        assert_eq!(line, "/dev/null", "the mount helper inherited {line}");
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn mount_fuse_unmounts_cleanly_on_sigint() {
    unmounts_cleanly_on("INT");
}

#[test]
fn mount_fuse_unmounts_cleanly_on_sigterm() {
    unmounts_cleanly_on("TERM");
}

#[test]
fn mount_fuse_unmounts_cleanly_on_sighup() {
    unmounts_cleanly_on("HUP");
}

/// A mount that a process still uses is not waited for once a second stop
/// signal arrives: the process says who holds it, cuts the mount off and
/// exits cleanly.
#[test]
fn second_signal_forces_a_busy_unmount() {
    let Some((root, mut child, mut stdout)) = mounted("busy") else {
        return;
    };
    let mut holder = Command::new("sleep")
        .arg("120")
        .current_dir(root.join("mnt"))
        .spawn()
        .unwrap();

    send("TERM", &child);
    // Past the few seconds in which the unmount itself waits.
    std::thread::sleep(Duration::from_secs(8));
    let waiting = child.try_wait().unwrap().is_none();
    if waiting {
        send("TERM", &child);
    }
    let status = exit_within(&mut child, Duration::from_secs(15));
    holder.kill().unwrap();
    holder.wait().unwrap();
    assert!(waiting, "exited while in use");

    let mut log = String::new();
    stdout.read_to_string(&mut log).unwrap();
    assert!(status.success(), "{status}\n{log}");
    assert!(log.contains(&format!("sleep ({})", holder.id())), "{log}");
    fs::remove_dir_all(&root).unwrap();
}
