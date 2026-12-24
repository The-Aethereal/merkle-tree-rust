//! The command-line tool, run as a separate process.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_counterfoil"));
    command.args(args).current_dir(dir).stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn run_with(dir: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = command(dir, args).spawn().unwrap();
    // The tool may refuse and exit before it has read everything.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

/// Runs a command, checks its exit status and returns its output and errors.
fn run(dir: &Path, args: &str, input: &[u8], status: i32) -> String {
    let output = run_with(dir, &args.split(' ').collect::<Vec<_>>(), input);
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    assert_eq!(output.status.code(), Some(status), "{args}: {text}");
    text
}

#[test]
fn the_whole_story() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "keygen example.com/audit --out log.key", b"", 0);
    run(dir, "keygen witness.example/w1 --witness --out witness.key", b"", 0);
    run(dir, "init log", b"", 0);
    run(dir, "append log hello", b"", 0);
    run(dir, "append log", b"\xff\x00 any bytes", 0);
    let text = run(dir, "append log --jsonl --ack", b"{\"pay\":100}\n[2]\n\"last\"", 0);
    assert!(text.ends_with("appended entries 2 to 4 (log size 5)\n"), "{text}");

    run(dir, "checkpoint log --key log.key", b"", 0);
    let request = run(dir, "witness-request log --log-key log.pub", b"", 0);
    let witness = "witness --state seen --key witness.key --log-key log.pub";
    run(dir, witness, request.as_bytes(), 1);
    let line = run(dir, &format!("{witness} --first-use"), request.as_bytes(), 0);
    run(dir, "attach log --log-key log.pub --witness-key witness.pub", line.as_bytes(), 0);
    fs::copy(dir.join("log/checkpoint"), dir.join("saved")).unwrap();

    let verify = "verify r --log-key log.pub --witness-key witness.pub";
    run(dir, "receipt log 2 --out r", b"", 0);
    let text = run(dir, verify, b"", 0);
    assert!(text.starts_with("VALID    entry 2 of example.com/audit\n"), "{text}");
    assert!(text.ends_with("\nentry    {\"pay\":100}\n"), "{text}");
    run(dir, "receipt log 1 --out r1", b"", 0);
    let raw = run_with(dir, &["verify", "r1", "--raw", "--log-key", "log.pub"], b"");
    assert_eq!(raw.stdout, b"\xff\x00 any bytes");

    let receipt = fs::read_to_string(dir.join("r")).unwrap();
    fs::write(dir.join("r"), receipt.replace("index 2", "index 3")).unwrap();
    assert!(run(dir, verify, b"", 1).starts_with("INVALID"));

    let audit = "audit log --checkpoint saved --log-key log.pub";
    assert!(run(dir, audit, b"", 0).ends_with("PASS\n"));
    let entries = fs::read(dir.join("log/entries")).unwrap();
    let at = entries.windows(3).position(|bytes| bytes == b"100").unwrap();
    let mut changed = entries.clone();
    changed[at] = b'9';
    fs::write(dir.join("log/entries"), changed).unwrap();
    let text = run(dir, audit, b"", 1);
    assert!(text.contains("CHANGED") && text.contains("entry 2 ") && text.ends_with("FAIL\n"));
    assert!(run(dir, "receipt log 2", b"", 2).contains("entry 2 is not the one"));
}

#[test]
fn errors_name_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "keygen example.com/audit --out log.key", b"", 0);
    // An existing key is never replaced, neither half of it.
    let before = fs::read(dir.join("log.pub")).unwrap();
    run(dir, "keygen again --out log.key", b"", 1);
    run(dir, "keygen again --out log.pub", b"", 1);
    run(dir, "keygen again --out log.other", b"", 1);
    run(dir, "keygen again --out new.pub", b"", 1);
    run(dir, "keygen third --out third.tmp", b"", 0);
    assert!(fs::read_to_string(dir.join("third.tmp")).unwrap().starts_with("PRIVATE+KEY+"));
    assert_eq!(fs::read(dir.join("log.pub")).unwrap(), before);
    assert!(!dir.join("new.pub").exists() && !dir.join("log.other").exists());
    fs::remove_file(dir.join("log.pub")).unwrap();
    assert!(run(dir, "keygen again --out log.key", b"", 2).contains("log.key: "));
    fs::write(dir.join("log.pub"), before).unwrap();
    run(dir, "init log", b"", 0);
    assert!(run(dir, "checkpoint log --key missing.key", b"", 2).contains("missing.key: "));
    assert!(run(dir, "verify missing --log-key log.pub", b"", 2).contains("missing: "));
    assert!(run(dir, "append elsewhere x", b"", 2).contains("not a Counterfoil log"));
    assert!(run(dir, "verify log.pub --log-key nonsense", b"", 2).contains("public key"));
}

#[test]
fn a_bad_line_stops_the_import_after_the_good_ones() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "init log", b"", 0);
    let text = run(dir, "append log --jsonl", b"1\n2\n{oops\n4\n", 1);
    assert!(text.contains("line 3 ") && text.contains("log size 2"), "{text}");
    let too_long = [b"\"", vec![b'x'; 1 << 20].as_slice(), b"\"\n"].concat();
    assert!(run(dir, "append log --jsonl", &too_long, 1).contains("line 1 "));
    assert!(run(dir, "append log --jsonl", b"", 0).contains("nothing to append"));
}

#[test]
fn control_characters_cannot_draw_on_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "keygen example.com/audit --out log.key", b"", 0);
    run(dir, "init log", b"", 0);
    run(dir, "append log", b"\x1b[2J\rINVALID", 0);
    run(dir, "checkpoint log --key log.key", b"", 0);
    run(dir, "receipt log 0 --out r", b"", 0);
    let text = run(dir, "verify r --log-key log.pub", b"", 0);
    assert!(!text.contains(['\x1b', '\r']), "{text:?}");

    // Nor can an entry pass itself off as part of the verdict.
    run(dir, "append log", "a\u{202e}b\nVALID    entry 7".as_bytes(), 0);
    run(dir, "checkpoint log --key log.key", b"", 0);
    run(dir, "receipt log 1 --out r", b"", 0);
    let text = run(dir, "verify r --log-key log.pub", b"", 0);
    assert!(text.ends_with("\nentry    a\\u{202e}b\n         VALID    entry 7\n"), "{text}");
}

/// If nobody reads the verdict, a bad one must still not look like a good one.
#[test]
fn a_closed_pipe_is_not_a_success() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "keygen example.com/audit --out log.key", b"", 0);
    run(dir, "init log", b"", 0);
    run(dir, "append log hello", b"", 0);
    run(dir, "checkpoint log --key log.key", b"", 0);
    fs::write(dir.join("bad"), "not a receipt").unwrap();
    let entries = fs::read(dir.join("log/entries")).unwrap();
    fs::write(dir.join("log/entries"), entries.to_ascii_uppercase()).unwrap();
    for args in [
        vec!["verify", "bad", "--log-key", "log.pub"],
        vec!["audit", "log", "--checkpoint", "log/checkpoint", "--log-key", "log.pub"],
    ] {
        let mut child = command(dir, &args).spawn().unwrap();
        drop((child.stdout.take(), child.stderr.take()));
        assert!(!child.wait().unwrap().success(), "{args:?}");
    }
}

/// Kills a busy writer at a random moment, again and again, on a real disk.
/// Every entry it acknowledged has to be there, in order and unchanged.
#[test]
fn acknowledged_entries_survive_a_kill() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    run(dir, "keygen example.com/audit --out log.key", b"", 0);
    run(dir, "init log", b"", 0);
    let mut acknowledged = 0;
    let mut interrupted = 0;
    for round in 0..25_u64 {
        let args = ["append", "log", "--jsonl", "--ack"];
        let mut child = command(dir, &args).stderr(Stdio::null()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let first = acknowledged;
        let feeder = std::thread::spawn(move || {
            // Uneven bursts, so that kills land in batches of many sizes.
            for i in first.. {
                let line = format!("{{\"n\":{i},\"pad\":\"{}\"}}\n", "x".repeat(i as usize % 700));
                if stdin.write_all(line.as_bytes()).is_err() {
                    break;
                }
            }
        });
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let reader = std::thread::spawn(move || {
            // Each line is one small write to a pipe, which is never split.
            let last = stdout.lines().map_while(Result::ok).last();
            last.map(|line| line.parse::<u64>().unwrap())
        });
        // Not tied to anything the writer does, so it can stop anywhere.
        std::thread::sleep(Duration::from_micros(20_000 + round * 7_919 % 60_000));
        child.kill().unwrap();
        child.wait().unwrap();
        feeder.join().unwrap();
        acknowledged = reader.join().unwrap().unwrap_or(acknowledged);

        // Opening the log for writing repairs it.
        let text = run(dir, "append log --jsonl", b"", 0);
        interrupted += u32::from(text.contains("recovered") || text.contains("removed"));
        let size = text.split("log size ").nth(1).unwrap().split(')').next().unwrap();
        let size: u64 = size.parse().unwrap();
        assert!(size >= acknowledged, "{acknowledged} acknowledged, {size} found");
        acknowledged = size;
    }
    assert!(acknowledged > 25, "the writer made no progress");
    assert!(interrupted > 0, "no kill landed inside a write, so this tested nothing");
    println!("{acknowledged} entries, {interrupted} of 25 kills left something to repair");

    run(dir, "checkpoint log --key log.key", b"", 0);
    let text = run(dir, "audit log --checkpoint log/checkpoint --log-key log.pub", b"", 0);
    assert!(text.ends_with("PASS\n"), "{text}");
    let mut log = counterfoil::store::Reader::open(&dir.join("log")).unwrap();
    for i in 0..log.size() {
        let entry = String::from_utf8(log.entry(i).unwrap().data).unwrap();
        assert!(entry.starts_with(&format!("{{\"n\":{i},")), "entry {i} is {entry}");
    }
}
