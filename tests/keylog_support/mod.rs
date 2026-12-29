//! A key log sink that keeps what it is given.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use tlskit::keylog::{KeyLog, KeyLogSink};

pub type Line = (&'static str, [u8; 32], Vec<u8>);

#[derive(Clone, Default)]
pub struct Recorder(Arc<Mutex<Vec<Line>>>);

impl KeyLogSink for Recorder {
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((label, *client_random, secret.to_vec()));
    }
}

/// A sink whose own `Debug` would print every secret: the handle must not call it.
impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0.lock().unwrap())
    }
}

impl Recorder {
    pub fn hook(&self) -> KeyLog {
        KeyLog::new(self.clone())
    }

    /// The lines so far, forgotten here.
    pub fn take(&self) -> Vec<Line> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

pub fn labels(lines: &[Line]) -> Vec<&'static str> {
    lines.iter().map(|l| l.0).collect()
}

/// The secret logged under `label`, which must be there once.
pub fn secret<'a>(lines: &'a [Line], label: &str) -> &'a [u8] {
    let mut found = lines.iter().filter(|l| l.0 == label);
    let first = found.next().unwrap_or_else(|| panic!("no {label}"));
    assert!(found.next().is_none(), "{label} twice");
    &first.2
}
