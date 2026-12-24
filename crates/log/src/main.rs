//! The `counterfoil` command-line tool.
//!
//! Exit status: 0 for success, 1 if something was checked and did not hold up,
//! 2 if the command could not be carried out.

use clap::{Args, Parser, Subcommand};
use counterfoil::audit::{History, audit};
use counterfoil::keys::{SecretKey, attach_cosignature, latest_checkpoint, sign_checkpoint};
use counterfoil::store::{Reader, Recovery, Writer};
use counterfoil::witness::{Request, cosign};
use counterfoil::{Error, files};
use counterfoil_verify::checkpoint::verify_checkpoint;
use counterfoil_verify::receipt::{MAX_ENTRY_LEN, MAX_RECEIPT_LEN};
use counterfoil_verify::{FormatError, KeyKind, Policy, Receipt, VerifiedReceipt, VerifierKey};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// A tamper-evident log with receipts anyone can check.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a signing key, and print the public key that verifiers need.
    Keygen {
        /// A name for the key, such as example.com/audit-log. A log's name is its key's name.
        name: String,
        /// Where to write the secret key, such as log.key. The public key goes to log.pub.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Make a witness key instead of a log key.
        #[arg(long)]
        witness: bool,
    },
    /// Create an empty log.
    Init { log: PathBuf },
    /// Append to a log. Returns once the entries are on disk.
    Append {
        log: PathBuf,
        /// The entry. Without it, all of stdin becomes one entry, of any bytes.
        #[arg(conflicts_with = "jsonl")]
        entry: Option<String>,
        /// Append each line of stdin as an entry. Every line must be valid JSON.
        #[arg(long)]
        jsonl: bool,
        /// With --jsonl, print the size of the log each time a batch is on disk.
        #[arg(long, requires = "jsonl")]
        ack: bool,
    },
    /// Sign the current state of a log. Keep a copy where the log's operator cannot reach it.
    Checkpoint {
        log: PathBuf,
        /// The log's secret key.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
    },
    /// Export one entry as a receipt that can be checked offline.
    Receipt {
        log: PathBuf,
        /// The entry's position, counted from 0.
        index: u64,
        /// Use this checkpoint instead of the log's latest one.
        #[arg(long, value_name = "FILE")]
        checkpoint: Option<PathBuf>,
        /// Write the receipt to a file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Check a receipt. Needs no network and no access to the log.
    Verify {
        receipt: PathBuf,
        #[command(flatten)]
        trust: Trust,
        /// Write the entry's exact bytes to stdout and everything else to stderr.
        #[arg(long)]
        raw: bool,
    },
    /// Re-read a whole log and compare it with a checkpoint saved earlier.
    Audit {
        log: PathBuf,
        /// The saved checkpoint.
        #[arg(long, value_name = "FILE")]
        checkpoint: PathBuf,
        #[command(flatten)]
        trust: Trust,
    },
    /// Print a request for a witness to cosign the latest checkpoint.
    WitnessRequest {
        log: PathBuf,
        /// The size this witness last cosigned.
        #[arg(long, default_value_t = 0, value_name = "SIZE")]
        old_size: u64,
        /// The log's public key, or a file that holds it.
        #[arg(long, value_name = "KEY", value_parser = public_key)]
        log_key: VerifierKey,
    },
    /// Act as a witness: read a request from stdin and cosign it if history was only extended.
    Witness {
        /// The directory where this witness remembers what it has seen.
        #[arg(long, value_name = "DIR")]
        state: PathBuf,
        /// The witness's secret key.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// The public key of the log to watch, or a file that holds it.
        #[arg(long, value_name = "KEY", value_parser = public_key)]
        log_key: VerifierKey,
        /// Accept a log this witness has not seen before.
        #[arg(long)]
        first_use: bool,
    },
    /// Read a witness's cosignature from stdin and add it to the latest checkpoint.
    Attach {
        log: PathBuf,
        #[command(flatten)]
        trust: Trust,
    },
}

/// Whom to trust. Get these keys from the people who hold them, never from a receipt.
#[derive(Args)]
struct Trust {
    /// The log's public key, or a file that holds it.
    #[arg(long, value_name = "KEY", value_parser = public_key)]
    log_key: VerifierKey,
    /// Also require a cosignature by this witness key, or file. May be repeated.
    #[arg(long, value_name = "KEY", value_parser = public_key)]
    witness_key: Vec<VerifierKey>,
    /// Require only this many of the witnesses instead of all.
    #[arg(long, value_name = "N")]
    witnesses: Option<usize>,
}

impl Trust {
    fn policy(self) -> Result<Policy, FormatError> {
        let required = self.witnesses.unwrap_or(self.witness_key.len());
        Policy::new(self.log_key, self.witness_key)?.require(required)
    }
}

fn public_key(text: &str) -> Result<VerifierKey, String> {
    let key = match fs::read_to_string(text) {
        Ok(content) => content.trim_end().parse(),
        Err(_) => text.parse(),
    };
    key.map_err(|error: FormatError| format!("not a file, and {error}"))
}

fn main() -> ExitCode {
    let error = match run(Cli::parse().command) {
        Ok(code) => return code,
        Err(error) => error,
    };
    // Nobody may be reading stderr either, and that must not matter.
    let _ = writeln!(io::stderr(), "error: {error}");
    match error {
        Error::Checkpoint(_) | Error::Proof(_) | Error::Refused(_) => ExitCode::FAILURE,
        // This includes a closed output pipe. It must not turn into a success,
        // because the verdict that could not be printed may have been bad.
        _ => ExitCode::from(2),
    }
}

fn run(command: Command) -> Result<ExitCode, Error> {
    let mut out = io::stdout().lock();
    match command {
        Command::Keygen { name, out: path, witness } => {
            let kind = if witness { KeyKind::Witness } else { KeyKind::Log };
            let public_path = path.with_extension("pub");
            if public_path.try_exists()? || public_path == path {
                let path = public_path.display();
                return Err(Error::Refused(format!(
                    "{path} exists, or is not a secret key's name"
                )));
            }
            let key = SecretKey::generate(&name, kind)?;
            key.save(&path)?;
            let public = format!("{}\n", key.public());
            files::replace(&public_path, public.as_bytes())?;
            write!(out, "{public}")?;
        }
        Command::Init { log } => drop(Writer::create(&log)?),
        Command::Append { log, entry, jsonl, ack } => {
            let (mut writer, recovery) = Writer::open(&log)?;
            report(&recovery);
            let first = writer.size();
            if jsonl {
                append_lines(&mut writer, &mut io::stdin().lock(), ack.then_some(&mut out))?;
            } else {
                let entry = match entry {
                    Some(entry) => entry.into_bytes(),
                    None => read_up_to(io::stdin().lock(), MAX_ENTRY_LEN)?,
                };
                writer.append(&[entry])?;
            }
            let (last, size) = (writer.size(), writer.size());
            match last - first {
                0 => writeln!(out, "nothing to append (log size {size})")?,
                1 => writeln!(out, "appended entry {first} (log size {size})")?,
                _ => writeln!(out, "appended entries {first} to {} (log size {size})", last - 1)?,
            }
        }
        Command::Checkpoint { log, key } => {
            write!(out, "{}", sign_checkpoint(&log, &SecretKey::load(&key)?)?)?;
        }
        Command::Receipt { log, index, checkpoint, out: path } => {
            let receipt = make_receipt(&log, index, checkpoint.as_deref())?.to_string();
            match path {
                Some(path) => files::replace(&path, receipt.as_bytes())?,
                None => write!(out, "{receipt}")?,
            }
        }
        Command::Verify { receipt, trust, raw } => {
            let bytes = read_up_to(files::named(&receipt, File::open(&receipt))?, MAX_RECEIPT_LEN)?;
            let policy = trust.policy()?;
            match Receipt::parse(&bytes).map_err(Into::into).and_then(|r| r.verify(&policy)) {
                Ok(verified) if raw => {
                    describe(&verified, &mut io::stderr())?;
                    out.write_all(&verified.entry.data)?;
                }
                Ok(verified) => {
                    describe(&verified, &mut out)?;
                    let entry = printable(&verified.entry.data).replace('\n', "\n         ");
                    writeln!(out, "entry    {entry}")?;
                }
                Err(error) => {
                    writeln!(io::stderr(), "INVALID  {error}")?;
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        Command::Audit { log, checkpoint, trust } => {
            return run_audit(&log, &checkpoint, &trust.policy()?, &mut out);
        }
        Command::WitnessRequest { log, old_size, log_key } => {
            write!(out, "{}", Request::new(&log, old_size, &log_key)?)?;
        }
        Command::Witness { state, key, log_key, first_use } => {
            let text = read_up_to(io::stdin().lock(), MAX_RECEIPT_LEN)?;
            let text = String::from_utf8(text).map_err(|_| FormatError("not UTF-8 text"))?;
            let request = Request::parse(&text)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let key = SecretKey::load(&key)?;
            write!(out, "{}", cosign(&state, &request, &log_key, &key, first_use, now)?)?;
        }
        Command::Attach { log, trust } => {
            let line = io::read_to_string(io::stdin().lock())?;
            let verified = attach_cosignature(&log, &line, &trust.policy()?)?;
            let size = verified.checkpoint.size;
            let names: Vec<_> = verified.cosignatures.iter().map(|c| c.witness.as_str()).collect();
            writeln!(out, "checkpoint of size {size} is cosigned by {}", names.join(", "))?;
        }
    }
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn warn(text: std::fmt::Arguments) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn report(recovery: &Recovery) {
    let Recovery { entries_kept, bytes_discarded, tree_rebuilt } = recovery;
    if *entries_kept > 0 {
        warn(format_args!("recovered {entries_kept} entries whose append was interrupted"));
    }
    if *bytes_discarded > 0 {
        warn(format_args!(
            "removed {bytes_discarded} bytes of an entry that was only partly written"
        ));
    }
    if *tree_rebuilt {
        warn(format_args!("rebuilt the 'tree' file from the entries"));
    }
}

/// Appends each line as an entry.
///
/// Lines that have already arrived share one batch, so a fast producer gets
/// large batches and a slow one gets each line on disk without delay.
fn append_lines(
    writer: &mut Writer,
    input: &mut impl Read,
    mut ack: Option<&mut impl Write>,
) -> Result<(), Error> {
    let mut input = BufReader::with_capacity(1 << 18, input);
    let mut batch = Vec::new();
    for number in 1.. {
        let mut line = Vec::new();
        let limit = MAX_ENTRY_LEN as u64 + 2;
        let done = input.by_ref().take(limit).read_until(b'\n', &mut line)? == 0;
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let is_json = serde_json::from_slice::<serde_json::Value>(&line).is_ok();
        let valid = is_json && line.len() <= MAX_ENTRY_LEN;
        if valid {
            batch.push(line);
        }
        // Commit what is good before reporting what is not.
        if done || !valid || !input.buffer().contains(&b'\n') {
            writer.append(&batch)?;
            if let Some(ack) = &mut ack
                && !batch.is_empty()
            {
                writeln!(ack, "{}", writer.size())?;
                ack.flush()?;
            }
            batch.clear();
        }
        if done {
            return Ok(());
        }
        if !valid {
            let size = writer.size();
            return Err(Error::Refused(format!(
                "line {number} is not valid JSON of at most {MAX_ENTRY_LEN} bytes; \
                 the lines before it were appended (log size {size})"
            )));
        }
    }
    unreachable!("the line number never runs out")
}

fn read_up_to(from: impl Read, limit: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    from.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(FormatError("the input is too large").into());
    }
    Ok(bytes)
}

fn make_receipt(log: &Path, index: u64, checkpoint: Option<&Path>) -> Result<Receipt, Error> {
    let checkpoint = match checkpoint {
        Some(path) => files::named(path, fs::read_to_string(path))?,
        None => latest_checkpoint(log)?
            .ok_or_else(|| Error::Refused("the log has no checkpoint yet".into()))?,
    };
    counterfoil::export_receipt(&mut Reader::open(log)?, index, checkpoint)
}

fn describe(verified: &VerifiedReceipt, out: &mut impl Write) -> io::Result<()> {
    let VerifiedReceipt { index, checkpoint, cosignatures, ignored_signatures, .. } = verified;
    writeln!(out, "VALID    entry {index} of {}", printable(checkpoint.origin.as_bytes()))?;
    writeln!(out, "         in the signed checkpoint of size {}", checkpoint.size)?;
    for cosignature in cosignatures {
        let (name, time) = (printable(cosignature.witness.as_bytes()), cosignature.time);
        writeln!(out, "         cosigned by {name} at Unix time {time}")?;
    }
    if *ignored_signatures > 0 {
        writeln!(out, "         {ignored_signatures} signature(s) by unknown keys were ignored")?;
    }
    Ok(())
}

fn run_audit(
    log: &Path,
    path: &Path,
    policy: &Policy,
    out: &mut impl Write,
) -> Result<ExitCode, Error> {
    let checkpoint =
        verify_checkpoint(&files::named(path, fs::read_to_string(path))?, policy)?.checkpoint;
    let report = audit(log, &checkpoint)?;
    let (covered, size) = (checkpoint.size, report.size);
    writeln!(out, "checkpoint  signature valid, covers the first {covered} entries")?;
    match report.history {
        History::Intact => {
            writeln!(out, "history     INTACT: those {covered} entries are unchanged")?
        }
        History::Changed => {
            writeln!(out, "history     CHANGED: those entries are not the ones that were signed")?
        }
        History::Truncated => {
            writeln!(out, "history     TRUNCATED: only {size} of {covered} entries are left")?;
        }
    }
    for index in &report.altered {
        writeln!(out, "entry {index:<5} ALTERED or unreadable")?;
    }
    if report.altered_count > report.altered.len() as u64 {
        writeln!(out, "            {} altered entries in total", report.altered_count)?;
    }
    // The entries are listed in order, so any that is covered comes first.
    let named = report.altered.first().is_some_and(|index| *index < covered);
    if report.history == History::Changed && !named {
        writeln!(out, "            the log's own hashes were rewritten to match the change,")?;
        writeln!(out, "            so it cannot tell which entry it was")?;
    }
    if report.bookkeeping_damaged {
        writeln!(out, "files       DAMAGED: 'tree' or 'commit' does not match the entries")?;
    }
    if report.history == History::Intact && size > covered {
        writeln!(
            out,
            "note        entries added since then, which it does not cover: {}",
            size - covered
        )?;
    }
    writeln!(out, "result      {}", if report.is_clean() { "PASS" } else { "FAIL" })?;
    out.flush()?;
    Ok(ExitCode::from(u8::from(!report.is_clean())))
}

/// Makes untrusted bytes safe to print. Control characters could move the cursor
/// and draw a false verdict, and others can hide or reorder text.
fn printable(bytes: &[u8]) -> String {
    let harmless = |c: char| match c {
        '\n' => true,
        // Bidirectional controls and characters without a width.
        '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' => false,
        '\u{2060}'..='\u{206f}' | '\u{feff}' => false,
        _ => !c.is_control(),
    };
    let show = |c: char| if harmless(c) { c.to_string() } else { c.escape_unicode().to_string() };
    String::from_utf8_lossy(bytes).chars().map(show).collect()
}
