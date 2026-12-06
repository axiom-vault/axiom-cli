//! `--password-fd` and `--new-password-fd`: create, open and re-key a vault
//! without a terminal. Every vault here is a synthetic throwaway.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "axiom-password-fd-it-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

/// Run `command` with `stdin` as its standard input, then end of input.
fn run(mut command: Command, stdin: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run axiom");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn axiom(args: &[&str], stdin: &[u8]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axiom"));
    command.args(args);
    run(command, stdin)
}

/// Like [`axiom`], with `file` open for reading as descriptor 3.
fn axiom_with_fd3(args: &[&str], stdin: &[u8], file: &Path) -> Output {
    let mut command = Command::new("sh");
    command
        .args(["-c", r#"file=$1; shift; exec "$@" 3<"$file""#, "sh"])
        .arg(file)
        .arg(env!("CARGO_BIN_EXE_axiom"))
        .args(args);
    run(command, stdin)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn create(root: &Path, password: &[u8]) -> (PathBuf, Output) {
    let vault = root.join("vault");
    let recovery = root.join("recovery.txt");
    let output = axiom(
        &[
            "vault",
            "create",
            "--name",
            "TestVault",
            "--path",
            vault.to_str().unwrap(),
            "--strength",
            "interactive",
            "--new-password-fd",
            "0",
            "--recovery-out",
            recovery.to_str().unwrap(),
        ],
        password,
    );
    (vault, output)
}

fn open(vault: &Path, password: &[u8]) -> Output {
    axiom(
        &[
            "--password-fd",
            "0",
            "vault",
            "open",
            "--path",
            vault.to_str().unwrap(),
        ],
        password,
    )
}

#[test]
fn vault_is_created_opened_and_rekeyed_without_a_terminal() {
    let root = scratch("flow");
    let (vault, created) = create(&root, b"first-synthetic\n");
    assert!(created.status.success(), "{}", stderr(&created));
    let words = fs::read_to_string(root.join("recovery.txt")).unwrap();
    assert_eq!(words.split_whitespace().count(), 24);

    assert!(open(&vault, b"first-synthetic\n").status.success());
    // The same bytes without the newline are the same password.
    assert!(open(&vault, b"first-synthetic").status.success());
    assert!(!open(&vault, b"wrong-synthetic\n").status.success());

    let new_password = root.join("new-password");
    fs::write(&new_password, b"second-synthetic\n").unwrap();
    fs::set_permissions(&new_password, fs::Permissions::from_mode(0o600)).unwrap();
    let change = [
        "password",
        "change",
        "--path",
        vault.to_str().unwrap(),
        "--password-fd",
        "0",
        "--new-password-fd",
        "3",
    ];
    let changed = axiom_with_fd3(&change, b"first-synthetic\n", &new_password);
    assert!(changed.status.success(), "{}", stderr(&changed));

    assert!(open(&vault, b"second-synthetic\n").status.success());
    assert!(!open(&vault, b"first-synthetic\n").status.success());

    // A descriptor on a file that others can read is refused like a password file.
    fs::set_permissions(&new_password, fs::Permissions::from_mode(0o644)).unwrap();
    let refused = axiom_with_fd3(&change, b"second-synthetic\n", &new_password);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("chmod 600"),
        "{}",
        stderr(&refused)
    );
    assert!(open(&vault, b"second-synthetic\n").status.success());

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn bad_new_passwords_create_no_vault() {
    let root = scratch("refused");
    for (password, expected) in [
        (&b"short\n"[..], "at least 8"),
        (b"", "--new-password-fd is empty"),
        (b"\n", "--new-password-fd is empty"),
    ] {
        let (vault, created) = create(&root, password);
        assert!(!created.status.success());
        assert!(stderr(&created).contains(expected), "{}", stderr(&created));
        assert!(!vault.exists());
        assert!(!root.join("recovery.txt").exists());
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn one_descriptor_cannot_supply_both_passwords() {
    let root = scratch("same-fd");
    let (vault, created) = create(&root, b"first-synthetic\n");
    assert!(created.status.success(), "{}", stderr(&created));

    let refused = axiom(
        &[
            "password",
            "change",
            "--path",
            vault.to_str().unwrap(),
            "--password-fd",
            "0",
            "--new-password-fd",
            "0",
        ],
        b"first-synthetic\nsecond-synthetic\n",
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("different descriptors"),
        "{}",
        stderr(&refused)
    );
    assert!(open(&vault, b"first-synthetic\n").status.success());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_descriptor_that_is_not_open_is_refused() {
    let root = scratch("closed-fd");
    let refused = axiom(
        &[
            "--password-fd",
            "9",
            "vault",
            "open",
            "--path",
            root.join("vault").to_str().unwrap(),
        ],
        b"",
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("not an open file descriptor"),
        "{}",
        stderr(&refused)
    );
    fs::remove_dir_all(&root).unwrap();
}
