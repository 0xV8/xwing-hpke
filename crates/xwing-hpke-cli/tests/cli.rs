//! Acceptance 8: every CLI command, in-process through `run` and once as the real binary.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use xwing_hpke::{Keyring, SecretKey};
use xwing_hpke_cli::{EXIT_ERROR, EXIT_OK, EXIT_USAGE, run};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-tests")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

fn cli(args: &[&str], stdin: &[u8]) -> Out {
    let mut argv = vec!["xwing-hpke"];
    argv.extend_from_slice(args);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(argv, &mut &stdin[..], &mut out, &mut err);
    Out {
        code,
        stdout: out,
        stderr: String::from_utf8(err).unwrap(),
    }
}

fn s(p: &std::path::Path) -> &str {
    p.to_str().unwrap()
}

fn keygen(d: &std::path::Path) -> (PathBuf, PathBuf) {
    let (sk, pk) = (d.join("sk.txt"), d.join("pk.txt"));
    let o = cli(
        &["keygen", "--secret-out", s(&sk), "--public-out", s(&pk)],
        b"",
    );
    assert_eq!((o.code, o.stderr.as_str()), (EXIT_OK, ""));
    (sk, pk)
}

#[test]
fn keygen_writes_files_with_mode_0600_and_refuses_to_overwrite() {
    let d = dir("keygen");
    let (sk, pk) = keygen(&d);
    let secret = std::fs::read_to_string(&sk).unwrap();
    assert!(secret.starts_with("pqe1sk:") && secret.ends_with('\n'));
    let public = std::fs::read_to_string(&pk).unwrap();
    assert!(public.starts_with("pqe1pk:"));
    assert_eq!(
        SecretKey::from_text(secret.trim())
            .unwrap()
            .public_key()
            .to_text(),
        public.trim()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&sk).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // refuses to overwrite either file; existing content stays untouched
    let again = cli(
        &[
            "keygen",
            "--secret-out",
            s(&sk),
            "--public-out",
            s(&d.join("pk2.txt")),
        ],
        b"",
    );
    assert_eq!(again.code, EXIT_ERROR);
    assert!(again.stderr.starts_with("error: io: "), "{}", again.stderr);
    assert_eq!(std::fs::read_to_string(&sk).unwrap(), secret);
    assert!(!d.join("pk2.txt").exists());
    // a public file that exists must not leave a freshly written secret behind
    let sk2 = d.join("sk2.txt");
    let clash = cli(
        &["keygen", "--secret-out", s(&sk2), "--public-out", s(&pk)],
        b"",
    );
    assert_eq!(clash.code, EXIT_ERROR);
    assert!(!sk2.exists());
    assert_eq!(std::fs::read_to_string(&pk).unwrap(), public);
}

#[test]
fn keygen_public_to_stdout_and_secret_never_to_stdout() {
    let d = dir("keygen-stdout");
    let sk = d.join("sk.txt");
    let o = cli(
        &["keygen", "--secret-out", s(&sk), "--public-out", "-"],
        b"",
    );
    assert_eq!(o.code, EXIT_OK);
    let line = String::from_utf8(o.stdout).unwrap();
    assert!(line.starts_with("pqe1pk:") && line.ends_with('\n'));
    assert_eq!(
        cli(&["public-key", "--secret-file", s(&sk)], b"").stdout,
        line.as_bytes()
    );

    let o = cli(
        &[
            "keygen",
            "--secret-out",
            "-",
            "--public-out",
            s(&d.join("p.txt")),
        ],
        b"",
    );
    assert_eq!(o.code, EXIT_USAGE);
    assert!(o.stderr.contains("stdout"));
    assert!(!d.join("p.txt").exists());
}

#[test]
fn key_id_public_key_and_data_key() {
    let d = dir("keys");
    let (sk, pk) = keygen(&d);
    let secret = SecretKey::from_text(std::fs::read_to_string(&sk).unwrap().trim()).unwrap();
    let pub_out = cli(&["public-key", "--secret-file", s(&sk)], b"");
    assert_eq!(pub_out.code, EXIT_OK);
    assert_eq!(
        String::from_utf8(pub_out.stdout).unwrap().trim(),
        std::fs::read_to_string(&pk).unwrap().trim()
    );
    let id = cli(&["key-id", "--public-file", s(&pk)], b"");
    assert_eq!(
        String::from_utf8(id.stdout).unwrap(),
        format!("{}\n", secret.id())
    );

    let dk = cli(&["data-key", "--public-file", s(&pk)], b"");
    assert_eq!(dk.code, EXIT_OK);
    let wrapped = String::from_utf8(dk.stdout).unwrap();
    assert!(wrapped.starts_with("pqe1wk:"));
    // the wrapped key joins the keyring of its secret key
    let ring =
        Keyring::from_text(&format!("{} {}", secret.to_text().as_str(), wrapped.trim())).unwrap();
    assert_eq!(ring.encrypt(b"x", b"", b"").unwrap()[3], b'F');
}

#[test]
fn seal_open_inspect_round_trips() {
    let d = dir("seal");
    let (sk, pk) = keygen(&d);
    let (sk_s, pk_s) = (s(&sk), s(&pk));
    let msg = b"post-quantum \x00\xff bytes";

    let sealed = cli(
        &[
            "seal",
            "--public-file",
            pk_s,
            "--aad",
            "a",
            "--context",
            "c",
        ],
        msg,
    );
    assert_eq!(sealed.code, EXIT_OK);
    assert_eq!(sealed.stdout[3], b'M');
    let opened = cli(
        &[
            "open",
            "--secret-file",
            sk_s,
            "--aad",
            "a",
            "--context",
            "c",
        ],
        &sealed.stdout,
    );
    assert_eq!((opened.code, opened.stdout.as_slice()), (EXIT_OK, &msg[..]));

    let text = cli(&["seal", "--public-file", pk_s, "--text"], msg);
    let armored = String::from_utf8(text.stdout.clone()).unwrap();
    assert!(armored.starts_with("pqe1m:") && armored.ends_with('\n'));
    let from_text = cli(&["open", "--secret-file", sk_s], &text.stdout);
    assert_eq!(from_text.stdout, msg);
    let padded = format!("\n  {}  \n", armored.trim());
    assert_eq!(
        cli(&["open", "--secret-file", sk_s], padded.as_bytes()).stdout,
        msg
    );

    // inspect: bytes and text, key id and length, no secrets
    let id = String::from_utf8(cli(&["key-id", "--public-file", pk_s], b"").stdout).unwrap();
    let info = String::from_utf8(cli(&["inspect"], &sealed.stdout).stdout).unwrap();
    assert_eq!(
        info,
        format!(
            "kind: M\nversion: 1\nsuite: 1\nkey_id: {}\nlength: {}\n",
            id.trim(),
            sealed.stdout.len()
        )
    );
    assert_eq!(
        cli(&["inspect"], armored.as_bytes()).stdout,
        info.as_bytes()
    );
    let secret_info =
        String::from_utf8(cli(&["inspect"], std::fs::read(&sk).unwrap().as_slice()).stdout)
            .unwrap();
    assert_eq!(
        secret_info,
        "kind: S\nversion: 1\nsuite: 1\nkey_id: -\nlength: 38\n"
    );

    // wrong aad, context or key: undifferentiated decryption_failed / unknown_key
    let bad = cli(
        &[
            "open",
            "--secret-file",
            sk_s,
            "--aad",
            "x",
            "--context",
            "c",
        ],
        &sealed.stdout,
    );
    assert_eq!(
        (bad.code, bad.stderr.as_str(), bad.stdout.len()),
        (EXIT_ERROR, "error: decryption_failed\n", 0)
    );
    let (sk2, _) = {
        let d2 = dir("seal-other");
        keygen(&d2)
    };
    let wrong_key = cli(&["open", "--secret-file", s(&sk2)], &sealed.stdout);
    assert_eq!(
        (wrong_key.code, wrong_key.stderr.as_str()),
        (EXIT_ERROR, "error: unknown_key\n")
    );
}

#[test]
fn error_exit_codes() {
    let d = dir("errors");
    let (sk, pk) = keygen(&d);
    let junk = d.join("junk.txt");
    std::fs::write(&junk, "not a key").unwrap();
    for args in [
        vec!["public-key", "--secret-file", s(&junk)],
        vec!["key-id", "--public-file", s(&junk)],
        vec!["data-key", "--public-file", s(&junk)],
        vec!["seal", "--public-file", s(&junk)],
        vec!["open", "--secret-file", s(&junk)],
    ] {
        let o = cli(&args, b"");
        assert_eq!(
            (o.code, o.stderr.as_str()),
            (EXIT_ERROR, "error: invalid_format\n"),
            "{args:?}"
        );
    }
    let missing = cli(&["key-id", "--public-file", s(&d.join("nope"))], b"");
    assert_eq!(missing.code, EXIT_ERROR);
    assert!(missing.stderr.starts_with("error: io: ") && missing.stderr.contains("not found"));
    // a public key file is not a secret key
    assert_eq!(
        cli(&["public-key", "--secret-file", s(&pk)], b"").stderr,
        "error: invalid_format\n"
    );
    // garbage and non-UTF-8 text armor
    assert_eq!(
        cli(&["open", "--secret-file", s(&sk)], b"hello").stderr,
        "error: invalid_format\n"
    );
    assert_eq!(
        cli(&["open", "--secret-file", s(&sk)], b"pqe1m:\xff").stderr,
        "error: invalid_format\n"
    );
    assert_eq!(
        cli(&["inspect"], b"hello").stderr,
        "error: invalid_format\n"
    );
    assert_eq!(cli(&["inspect"], b"").code, EXIT_ERROR);
}

#[test]
fn usage_errors_exit_2_and_help_exits_0() {
    for args in [
        vec![],
        vec!["bogus"],
        vec!["keygen"],
        vec!["open"],
        vec!["open", "--secret-file", "a", "--secret-env", "B"],
        vec!["seal", "--secret", "pqe1sk:AAAA"],
    ] {
        let o = cli(&args, b"");
        assert_eq!(o.code, EXIT_USAGE, "{args:?}");
        assert!(
            o.stderr.contains("Usage") || o.stderr.contains("usage"),
            "{args:?}: {}",
            o.stderr
        );
        assert!(o.stdout.is_empty());
    }
    let help = cli(&["--help"], b"");
    assert_eq!(help.code, EXIT_OK);
    assert!(String::from_utf8(help.stdout).unwrap().contains("keygen"));
    assert!(
        String::from_utf8(cli(&["--version"], b"").stdout)
            .unwrap()
            .starts_with("xwing-hpke ")
    );
}

struct Failing;
impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("boom"))
    }
}
impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("boom"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stream_failures_are_reported() {
    let d = dir("streams");
    let (sk, pk) = keygen(&d);
    let mut err = Vec::new();
    let code = run(
        ["xwing-hpke", "inspect"],
        &mut Failing,
        &mut Vec::new(),
        &mut err,
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .starts_with("error: io: stdin: ")
    );
    let mut err = Vec::new();
    let code = run(
        ["xwing-hpke", "key-id", "--public-file", s(&pk)],
        &mut io::empty(),
        &mut Failing,
        &mut err,
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .starts_with("error: io: stdout: ")
    );
    // keygen to a failing stdout removes the secret again
    let sk2 = d.join("sk2.txt");
    let code = run(
        [
            "xwing-hpke",
            "keygen",
            "--secret-out",
            s(&sk2),
            "--public-out",
            "-",
        ],
        &mut io::empty(),
        &mut Failing,
        &mut Vec::new(),
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(!sk2.exists());
    let _ = sk;
}

fn binary(args: &[&str], envs: &[(&str, &str)], stdin: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xwing-hpke"))
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn real_binary_with_secret_from_environment() {
    let d = dir("binary");
    let (sk, pk) = keygen(&d);
    let secret_text = std::fs::read_to_string(&sk).unwrap();
    let sealed = binary(
        &["seal", "--public-file", s(&pk), "--context", "env"],
        &[],
        b"through the binary",
    );
    assert_eq!(sealed.status.code(), Some(0));
    let opened = binary(
        &["open", "--secret-env", "PQE_CLI_SECRET", "--context", "env"],
        &[("PQE_CLI_SECRET", secret_text.trim())],
        &sealed.stdout,
    );
    assert_eq!(opened.stdout, b"through the binary");
    // unset or empty variable: invalid_argument, exit 1; usage error: exit 2
    let unset = binary(
        &["open", "--secret-env", "PQE_CLI_UNSET"],
        &[],
        &sealed.stdout,
    );
    assert_eq!(
        (
            unset.status.code(),
            String::from_utf8(unset.stderr).unwrap().as_str()
        ),
        (Some(1), "error: invalid_argument\n")
    );
    assert_eq!(
        binary(
            &["open", "--secret-env", "PQE_CLI_EMPTY"],
            &[("PQE_CLI_EMPTY", "")],
            b""
        )
        .status
        .code(),
        Some(1)
    );
    assert_eq!(binary(&["nonsense"], &[], b"").status.code(), Some(2));
}

/// Accepts writes but fails to flush.
struct FlushFails;
impl Write for FlushFails {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush failed"))
    }
}

#[test]
fn keygen_removes_the_secret_when_the_public_key_cannot_be_flushed() {
    let d = dir("flush");
    let sk = d.join("sk.txt");
    let mut err = Vec::new();
    let code = run(
        [
            "xwing-hpke",
            "keygen",
            "--secret-out",
            s(&sk),
            "--public-out",
            "-",
        ],
        &mut io::empty(),
        &mut FlushFails,
        &mut err,
    );
    assert_eq!(code, EXIT_ERROR);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .starts_with("error: io: stdout: ")
    );
    assert!(
        !sk.exists(),
        "secret key must not survive a failed delivery"
    );
}
