use crossterm::event::KeyCode;
use rscapy_pcap::{
    archive::ArchiveReader,
    continuous::{ContinuousCapture, RecordEntry},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread,
};

/// Only one outstanding read. Slow storage never holds the capture or UI lock.
pub(super) struct History {
    cancel: Arc<AtomicBool>,
    requests: SyncSender<u64>,
    results: Receiver<Result<RecordEntry, String>>,
    pub total: u64,
    pub current: Option<RecordEntry>,
}
impl Drop for History {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}
impl History {
    pub fn open(capture: &ContinuousCapture) -> Result<Self, String> {
        let stats = capture.statistics()?;
        let total = stats.saved_packets;
        if total == 0 {
            return Err("No saved packets yet".into());
        }
        let path = capture.config().output.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let (requests, rx) = mpsc::sync_channel(1);
        let (tx, results) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("rscapy-history".into())
            .spawn(move || {
                let mut reader =
                    match ArchiveReader::snapshot(&path, stats.archive_files, total, || {
                        stop.load(Ordering::Relaxed)
                    }) {
                        Ok(reader) => reader,
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    };
                for index in std::iter::once(0).chain(rx) {
                    let result = reader.read(index).map(|record| RecordEntry {
                        sequence: index + 1,
                        record: Arc::new(record),
                    });
                    if tx.send(result).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            cancel,
            requests,
            results,
            total,
            current: None,
        })
    }
    pub fn poll(&mut self) -> Result<bool, String> {
        match self.results.try_recv() {
            Ok(result) => {
                self.current = Some(result?);
                Ok(true)
            }
            Err(TryRecvError::Empty) => Ok(false),
            Err(TryRecvError::Disconnected) => Err("History reader stopped".into()),
        }
    }
    pub fn navigate(&mut self, key: KeyCode) -> Result<bool, String> {
        let Some(row) = &self.current else {
            return Ok(false);
        };
        let index = row.sequence - 1;
        let next = match key {
            KeyCode::Left => index.saturating_sub(1),
            KeyCode::Right => (index + 1).min(self.total - 1),
            KeyCode::Home => 0,
            KeyCode::End => self.total - 1,
            KeyCode::PageUp => index.saturating_sub(100),
            KeyCode::PageDown => index.saturating_add(100).min(self.total - 1),
            _ => return Ok(false),
        };
        if next == index {
            return Ok(false);
        }
        self.requests.try_send(next).map_err(|e| e.to_string())?;
        self.current = None;
        Ok(true)
    }
}
