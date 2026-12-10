//! `xwing-hpke` command line interface. [`run`] is the whole program, so it can be tested
//! in-process; `main.rs` only forwards the process streams and the exit code.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use clap::{ArgGroup, Args, Parser, Subcommand};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use xwing_hpke::{ErrorCode, Keyring, PublicKey, SecretKey, inspect};
use zeroize::Zeroizing;

/// Exit code for success.
pub const EXIT_OK: i32 = 0;
/// Exit code for crypto, format and I/O errors.
pub const EXIT_ERROR: i32 = 1;
/// Exit code for usage errors.
pub const EXIT_USAGE: i32 = 2;

#[derive(Parser)]
#[command(
    name = "xwing-hpke",
    version,
    about = "Post-quantum hybrid encryption (X-Wing in HPKE)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Binding {
    /// Additional authenticated data (UTF-8)
    #[arg(long, default_value = "")]
    aad: String,
    /// Context string (UTF-8)
    #[arg(long, default_value = "")]
    context: String,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a key pair
    Keygen {
        /// File for the secret key (created with mode 0600, never overwritten)
        #[arg(long)]
        secret_out: PathBuf,
        /// File for the public key, or `-` for stdout
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Print the public key of a secret key
    PublicKey {
        /// File holding the `pqe1sk:` key
        #[arg(long)]
        secret_file: PathBuf,
    },
    /// Print the key id of a public key
    KeyId {
        /// File holding the `pqe1pk:` key
        #[arg(long)]
        public_file: PathBuf,
    },
    /// Generate a data key and print it wrapped to a public key
    DataKey {
        /// File holding the `pqe1pk:` key
        #[arg(long)]
        public_file: PathBuf,
    },
    /// Encrypt stdin to a public key
    Seal {
        /// File holding the `pqe1pk:` key
        #[arg(long)]
        public_file: PathBuf,
        #[command(flatten)]
        binding: Binding,
        /// Write the `pqe1m:` text form instead of bytes
        #[arg(long)]
        text: bool,
    },
    /// Decrypt stdin (bytes or text armor)
    #[command(group(ArgGroup::new("secret").required(true).multiple(false).args(["secret_file", "secret_env"])))]
    Open {
        /// File holding the secret key (or a keyring)
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Environment variable holding the secret key (or a keyring)
        #[arg(long)]
        secret_env: Option<String>,
        #[command(flatten)]
        binding: Binding,
    },
    /// Describe stdin (bytes or text armor); never prints secrets
    Inspect,
}

/// Failure of a command; printed as one line on stderr.
enum Failure {
    Crypto(xwing_hpke::Error),
    Io(String, std::io::Error),
    Usage(&'static str),
}

impl From<xwing_hpke::Error> for Failure {
    fn from(e: xwing_hpke::Error) -> Self {
        Failure::Crypto(e)
    }
}

type Outcome = Result<(), Failure>;

struct Streams<'a> {
    stdin: &'a mut dyn Read,
    stdout: &'a mut dyn Write,
}

fn io_err(what: &Path) -> impl FnOnce(std::io::Error) -> Failure + '_ {
    move |e| Failure::Io(what.display().to_string(), e)
}

fn stream_err(what: &'static str) -> impl FnOnce(std::io::Error) -> Failure {
    move |e| Failure::Io(what.to_string(), e)
}

/// Runs the CLI with `args` (including the program name); returns the process exit code.
pub fn run<I, T>(
    args: I,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let rendered = e.render().to_string();
            let code = e.exit_code();
            let out: &mut dyn Write = if e.use_stderr() { stderr } else { stdout };
            let _ = out.write_all(rendered.as_bytes());
            return if code == 0 { EXIT_OK } else { EXIT_USAGE };
        }
    };
    let mut streams = Streams { stdin, stdout };
    let result = execute(cli.command, &mut streams)
        .and_then(|()| streams.stdout.flush().map_err(stream_err("stdout")));
    match result {
        Ok(()) => EXIT_OK,
        Err(Failure::Crypto(e)) => {
            let _ = writeln!(stderr, "error: {}", e.code());
            EXIT_ERROR
        }
        Err(Failure::Io(what, e)) => {
            let _ = writeln!(stderr, "error: io: {what}: {}", e.kind());
            EXIT_ERROR
        }
        Err(Failure::Usage(msg)) => {
            let _ = writeln!(stderr, "error: {msg}");
            EXIT_USAGE
        }
    }
}

fn read_text(path: &Path) -> Result<Zeroizing<String>, Failure> {
    fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(io_err(path))
}

fn read_stdin(streams: &mut Streams<'_>) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut buf = Zeroizing::new(Vec::new());
    streams
        .stdin
        .read_to_end(&mut buf)
        .map_err(stream_err("stdin"))?;
    Ok(buf)
}

fn emit(streams: &mut Streams<'_>, bytes: &[u8]) -> Outcome {
    streams
        .stdout
        .write_all(bytes)
        .map_err(stream_err("stdout"))
}

/// Creates `path` exclusively (never overwrites); secret files get mode 0600 on Unix.
fn create_new(path: &Path, secret: bool) -> Result<fs::File, Failure> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    opts.open(path).map_err(io_err(path))
}

fn keygen(streams: &mut Streams<'_>, secret_out: &Path, public_out: &Path) -> Outcome {
    if secret_out == Path::new("-") {
        return Err(Failure::Usage("the secret key cannot be written to stdout"));
    }
    let sk = SecretKey::generate()?;
    let public_line = format!("{}\n", sk.public_key().to_text());
    let secret_text = sk.to_text();
    // one zeroizing line with room for the newline, so pushing never reallocates
    let mut secret_line = Zeroizing::new(String::with_capacity(secret_text.len() + 1));
    secret_line.push_str(&secret_text);
    secret_line.push('\n');
    let mut secret_file = create_new(secret_out, true)?;
    let written = secret_file
        .write_all(secret_line.as_bytes())
        .map_err(io_err(secret_out))
        .and_then(|()| write_public(streams, public_out, &public_line));
    if written.is_err() {
        // never leave a secret key behind without its public half having been delivered
        let _ = fs::remove_file(secret_out);
    }
    written
}

fn write_public(streams: &mut Streams<'_>, public_out: &Path, line: &str) -> Outcome {
    if public_out == Path::new("-") {
        emit(streams, line.as_bytes())?;
        // delivered means flushed: the caller removes the secret file if this fails
        return streams.stdout.flush().map_err(stream_err("stdout"));
    }
    create_new(public_out, false)?
        .write_all(line.as_bytes())
        .map_err(io_err(public_out))
}

fn load_public(path: &Path) -> Result<PublicKey, Failure> {
    Ok(PublicKey::from_text(read_text(path)?.trim())?)
}

fn load_secret_ring(file: Option<PathBuf>, env: Option<String>) -> Result<Keyring, Failure> {
    match (file, env) {
        (Some(path), _) => Ok(Keyring::from_text(&read_text(&path)?)?),
        // clap guarantees one of the two; an absent name resolves to invalid_argument
        (None, var) => Ok(Keyring::from_env(&var.unwrap_or_default())?),
    }
}

/// Input that is `pqe1...` text armor (surrounding whitespace allowed) or raw bytes.
fn is_text_armor(input: &[u8]) -> bool {
    input.trim_ascii_start().starts_with(b"pqe1")
}

fn execute(command: Command, streams: &mut Streams<'_>) -> Outcome {
    match command {
        Command::Keygen {
            secret_out,
            public_out,
        } => keygen(streams, &secret_out, &public_out),
        Command::PublicKey { secret_file } => {
            let sk = SecretKey::from_text(read_text(&secret_file)?.trim())?;
            emit(
                streams,
                format!("{}\n", sk.public_key().to_text()).as_bytes(),
            )
        }
        Command::KeyId { public_file } => emit(
            streams,
            format!("{}\n", load_public(&public_file)?.id()).as_bytes(),
        ),
        Command::DataKey { public_file } => {
            let wrapped =
                xwing_hpke::DataKey::generate()?.wrap_text(&load_public(&public_file)?)?;
            emit(streams, format!("{wrapped}\n").as_bytes())
        }
        Command::Seal {
            public_file,
            binding,
            text,
        } => {
            let pk = load_public(&public_file)?;
            let input = read_stdin(streams)?;
            let mut ring = Keyring::new();
            ring.add_public_key(pk)?;
            let (aad, ctx) = (binding.aad.as_bytes(), binding.context.as_bytes());
            if text {
                emit(
                    streams,
                    format!("{}\n", ring.encrypt_text(&input, aad, ctx)?).as_bytes(),
                )
            } else {
                emit(streams, &ring.seal(&input, aad, ctx)?)
            }
        }
        Command::Open {
            secret_file,
            secret_env,
            binding,
        } => {
            let ring = load_secret_ring(secret_file, secret_env)?;
            let input = read_stdin(streams)?;
            let (aad, ctx) = (binding.aad.as_bytes(), binding.context.as_bytes());
            let plain = if is_text_armor(&input) {
                let text = std::str::from_utf8(&input)
                    .map_err(|_| Failure::Crypto(ErrorCode::InvalidFormat.into()))?;
                ring.decrypt_text(text.trim(), aad, ctx)?
            } else {
                ring.decrypt(&input, aad, ctx)?
            };
            emit(streams, &Zeroizing::new(plain))
        }
        Command::Inspect => {
            let input = read_stdin(streams)?;
            let input: &[u8] = if is_text_armor(&input) {
                input.trim_ascii()
            } else {
                &input
            };
            let i = inspect(input)?;
            let kid = i.key_id.map_or_else(|| "-".to_string(), |k| k.to_string());
            emit(
                streams,
                format!(
                    "kind: {}\nversion: {}\nsuite: {}\nkey_id: {}\nlength: {}\n",
                    i.kind, i.version, i.suite, kid, i.len
                )
                .as_bytes(),
            )
        }
    }
}
