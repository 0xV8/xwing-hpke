//! Small helpers shared by the e2e programs: argument parsing and keyring loading.
use xwing_hpke::Keyring;
use std::collections::HashMap;

/// `--flag value` pairs plus bare positional words (the sub-command).
pub struct Args {
    pub flags: HashMap<String, String>,
    pub words: Vec<String>,
}

impl Args {
    pub fn parse() -> Args {
        let mut flags = HashMap::new();
        let mut words = Vec::new();
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                flags.insert(name.to_string(), it.next().unwrap_or_default());
            } else {
                words.push(a);
            }
        }
        Args { flags, words }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.flags.get(name).map(String::as_str)
    }

    pub fn need(&self, name: &str) -> String {
        self.get(name)
            .unwrap_or_else(|| die(&format!("missing --{name}")))
            .to_string()
    }
}

pub fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

/// The keyring from `XWING_HPKE_KEYS`.
pub fn keyring() -> Keyring {
    Keyring::from_env("XWING_HPKE_KEYS").unwrap_or_else(|e| die(&format!("keyring: {e}")))
}
