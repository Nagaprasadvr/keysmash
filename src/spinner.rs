//! A stderr spinner as in quantumraft, shown only if the work outlasts `DELAY` so fast runs don't flicker.

use std::io::{IsTerminal, Write};
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::style::Palette;

const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const DELAY: Duration = Duration::from_millis(150);
const TICK: Duration = Duration::from_millis(100);

/// Progress text shown after the label; long searches update it, the spinner thread reads it each tick.
static STATUS: Mutex<String> = Mutex::new(String::new());

pub fn status(s: String) {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = s;
}

/// Spins until dropped; dropping wakes the thread at once and erases the line.
pub struct Spinner {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Spinner {
    /// Off when stderr is not a terminal, has no colors (NO_COLOR, TERM=dumb) or no thread can be spawned.
    pub fn start(label: String) -> Self {
        let tty = std::io::stderr().is_terminal();
        let p = Palette::for_stream(tty);
        if !tty || !p.is_on() {
            return Spinner { stop: None, thread: None };
        }
        let (stop, rx) = mpsc::channel();
        let thread = std::thread::Builder::new().spawn(move || spin(&rx, &label, p)).ok();
        Spinner { stop: Some(stop), thread }
    }
}

// Each wait returns early (Disconnected) as soon as the Spinner drops its Sender.
fn spin(rx: &mpsc::Receiver<()>, label: &str, p: Palette) {
    if rx.recv_timeout(DELAY) != Err(RecvTimeoutError::Timeout) {
        return;
    }
    for frame in FRAMES.iter().cycle() {
        let st = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let _ = write!(std::io::stderr(), "\r\x1b[K{}{frame}{} {label} {}{st}{}", p.scheme(), p.reset(), p.label(), p.reset());
        if rx.recv_timeout(TICK) != Err(RecvTimeoutError::Timeout) {
            break;
        }
    }
    let _ = write!(std::io::stderr(), "\r\x1b[K");
}

impl Drop for Spinner {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
