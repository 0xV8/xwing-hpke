//! `Keyring::from_env` with real environment variables. This binary holds a single test so
//! mutating the process environment cannot race with other threads.

use xwing_hpke::{ErrorCode, Keyring, SecretKey};

#[test]
fn from_env_reads_unsets_and_empty() {
    let sk = SecretKey::generate().unwrap();
    // SAFETY: this test binary contains exactly one test, so no other thread reads the environment.
    unsafe {
        std::env::set_var("PQE_TEST_RING", sk.to_text().as_str());
        std::env::set_var("PQE_TEST_EMPTY", "");
        std::env::set_var("PQE_TEST_BLANK", "  \n ");
        std::env::set_var("PQE_TEST_BAD", "not-a-key");
    }
    let ring = Keyring::from_env("PQE_TEST_RING").unwrap();
    assert_eq!(ring.primary_public_key().unwrap().id(), sk.id());
    for var in ["PQE_TEST_EMPTY", "PQE_TEST_BLANK", "PQE_TEST_MISSING"] {
        assert_eq!(
            Keyring::from_env(var).unwrap_err().code(),
            ErrorCode::InvalidArgument,
            "{var}"
        );
    }
    assert_eq!(
        Keyring::from_env("PQE_TEST_BAD").unwrap_err().code(),
        ErrorCode::InvalidFormat
    );
}
