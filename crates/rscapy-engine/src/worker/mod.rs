use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, TryRecvError},
};

use std::thread;

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub enum WorkerResult<T> {
    Pending,
    Finished(Result<T, String>),
    Disconnected,
}

pub struct Worker<T> {
    cancellation: CancellationToken,
    receiver: Receiver<Result<T, String>>,
}

impl<T: Send + 'static> Worker<T> {
    pub fn spawn(
        task: impl FnOnce(CancellationToken) -> Result<T, String> + Send + 'static,
    ) -> std::io::Result<Self> {
        let cancellation = CancellationToken::default();

        let token = cancellation.clone();

        let (sender, receiver) = mpsc::sync_channel(1);

        thread::Builder::new()
            .name("rscapy-worker".into())
            .spawn(move || {
                let result = task(token);
                let _ = sender.send(result);
            })?;

        Ok(Self {
            cancellation,
            receiver,
        })
    }

    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    pub fn poll(&self) -> WorkerResult<T> {
        match self.receiver.try_recv() {
            Ok(result) => WorkerResult::Finished(result),

            Err(TryRecvError::Empty) => WorkerResult::Pending,

            Err(TryRecvError::Disconnected) => WorkerResult::Disconnected,
        }
    }

    pub fn wait(self) -> Result<T, String> {
        self.receiver.recv().map_err(|error| error.to_string())?
    }
}

impl<T> Drop for Worker<T> {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}
