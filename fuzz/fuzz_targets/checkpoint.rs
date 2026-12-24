//! Signed notes, checkpoints and public keys.
#![no_main]
use counterfoil_verify::VerifierKey;
use counterfoil_verify::checkpoint::read_checkpoint;
use counterfoil_verify::note::Note;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(key) = text.parse::<VerifierKey>() {
        assert_eq!(key.to_string(), text);
    }
    if let Ok(note) = Note::parse(text) {
        let lines: String = note.signatures.iter().map(|line| format!("{line}\n")).collect();
        assert_eq!(format!("{}\n{lines}", note.text), text);
        if let Ok(checkpoint) = read_checkpoint(text) {
            assert_eq!(checkpoint.to_string(), note.text);
        }
    }
});
