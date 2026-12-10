//! A failing OS RNG must surface as `rng_failure` on every path, never as a panic or a
//! fallback. The test re-runs itself as a child process with a preloaded shim (tests/rng_shim.c)
//! that makes `getrandom(2)` fail on demand. Needs a C compiler (`$CC`, else `cc`).

// `LD_PRELOAD` interposition of `getrandom` works with glibc's dynamic loader only.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::path::PathBuf;
use std::process::Command;
use xwing_hpke::http::{self, MemoryReplayStore};
use xwing_hpke::{DataKey, ErrorCode, Keyring, SecretKey};

const NOW: u64 = 1_700_000_000;

fn code<T: std::fmt::Debug>(r: xwing_hpke::Result<T>) -> ErrorCode {
    r.unwrap_err().code()
}

/// Runs inside the child: every operation that needs randomness fails with `rng_failure`.
fn child(flag: &str) {
    let sk = SecretKey::generate().unwrap();
    let pk = sk.public_key().clone();
    let dk = DataKey::generate().unwrap();
    let ring = Keyring::from_text(&sk.to_text()).unwrap();
    let m = pk.seal(b"x", b"a", b"c").unwrap();
    let w = dk.wrap(&pk).unwrap();
    let f = dk.encrypt(b"x", b"a", b"c").unwrap();
    let (q, _opener) = http::seal_request(&pk, "POST", "/", "t", b"x", NOW).unwrap();
    let sealer = http::open_request(&ring, "POST", "/", &q, NOW, 300)
        .unwrap()
        .sealer;
    let store = MemoryReplayStore::default();

    std::fs::write(flag, b"fail").unwrap();

    let rng = ErrorCode::RngFailure;
    assert_eq!(code(SecretKey::generate()), rng);
    assert_eq!(code(DataKey::generate()), rng);
    assert_eq!(code(pk.seal(b"x", b"a", b"c")), rng);
    assert_eq!(code(sk.open(&m, b"a", b"c")), rng, "open must not panic");
    assert_eq!(code(ring.decrypt(&m, b"a", b"c")), rng);
    assert_eq!(code(ring.encrypt(b"x", b"a", b"c")), rng);
    assert_eq!(code(dk.wrap(&pk)), rng);
    assert_eq!(code(DataKey::unwrap(&w, &sk)), rng);
    assert_eq!(code(dk.encrypt(b"x", b"a", b"c")), rng);
    assert_eq!(code(http::seal_request(&pk, "GET", "/", "", b"", NOW)), rng);
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &q, NOW, 300)),
        rng
    );
    assert_eq!(
        code(http::open_request_checked(
            &ring, &store, "POST", "/", &q, NOW, 300
        )),
        rng
    );
    assert_eq!(code(sealer.seal(200, "t", b"x")), rng);
    // operations that need no randomness keep working
    assert_eq!(dk.decrypt(&f, b"a", b"c").unwrap(), b"x");
    assert!(SecretKey::from_bytes(&sk.to_bytes()).is_ok());
    println!("RNG_CHILD_OK");
}

#[test]
fn rng_failure_is_an_error_not_a_panic() {
    if let Ok(flag) = std::env::var("PQE_FAIL_FLAG") {
        return child(&flag);
    }
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("rng-shim-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let so = dir.join("libfailrng.so");
    let cc = Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".to_string()))
        .args(["-shared", "-fPIC", "-O1", "-o"])
        .arg(&so)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rng_shim.c"))
        .status()
        .expect("a C compiler ($CC or cc) is required to build the getrandom shim");
    assert!(cc.success());
    let flag = dir.join("fail.flag");
    let _ = std::fs::remove_file(&flag);
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "rng_failure_is_an_error_not_a_panic",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("LD_PRELOAD", &so)
        .env("PQE_FAIL_FLAG", &flag)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("RNG_CHILD_OK"),
        "child failed:\n{stdout}\n{stderr}"
    );
}
