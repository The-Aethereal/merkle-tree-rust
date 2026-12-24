//! Runs every `$` example in the README, in order, and compares the output.

use std::path::Path;
use std::process::{Command, Stdio};

/// The examples: each command, and the output that the README shows for it.
fn examples(readme: &str) -> Vec<(String, String)> {
    let mut examples: Vec<(String, String)> = Vec::new();
    let blocks = readme.split("```console\n").skip(1);
    for line in blocks.flat_map(|block| block.split("```").next().unwrap().lines()) {
        match line.strip_prefix("$ ") {
            Some(command) => examples.push((command.to_owned(), String::new())),
            None => examples.last_mut().expect("a command comes first").1 += &format!("{line}\n"),
        }
    }
    examples
}

/// Replaces what is random, such as hashes and signatures, and the time.
fn mask(text: &str) -> String {
    let is_base64 = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
    let word = |word: &str| {
        let key_id = word.split('+').nth(1).filter(|id| id.len() == 8);
        if word.contains('.') && key_id.is_some() {
            format!("{}+KEY", word.split('+').next().unwrap())
        } else if word.len() >= 44 && word.chars().all(is_base64) {
            "BASE64".into()
        } else if word.len() == 10 && word.chars().all(|c| c.is_ascii_digit()) {
            "TIME".into()
        } else {
            word.to_owned()
        }
    };
    let line = |line: &str| line.split(' ').map(word).collect::<Vec<_>>().join(" ");
    text.trim_end().lines().map(line).collect::<Vec<_>>().join("\n")
}

#[test]
fn examples_in_the_readme_are_real() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let examples = examples(&std::fs::read_to_string(root.join("README.md")).unwrap());
    assert!(examples.len() > 25, "found only {} examples", examples.len());

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("demo")).unwrap();
    std::fs::copy(root.join("demo/events.jsonl"), dir.path().join("demo/events.jsonl")).unwrap();

    // One shell for all of them, so that files and `$?` carry over.
    let script: String = examples
        .iter()
        .map(|(command, _)| format!("{command}\n(s=$?; printf '\\n@@@\\n'; exit $s)\n"))
        .collect();
    let bin = Path::new(env!("CARGO_BIN_EXE_counterfoil")).parent().unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let output = Command::new("sh")
        .args(["-c", &format!("exec 2>&1\n{script}")])
        .current_dir(dir.path())
        .env("PATH", path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let output = String::from_utf8(output.stdout).unwrap();
    let actual: Vec<&str> = output.split("\n@@@\n").collect();
    assert_eq!(actual.len(), examples.len() + 1, "{output}");
    for ((command, expected), actual) in examples.iter().zip(actual) {
        assert_eq!(mask(actual), mask(expected), "\n$ {command}\n{actual}");
    }
}
