//! Termination signals of the process.

use std::{io::Result, time::Duration};

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::info;

/// How long open connections may finish once termination is requested.
pub(crate) const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long background workers may finish after the listeners have stopped.
/// Together with the drain and the telemetry flush this stays below the
/// 30 seconds orchestrators allow before they kill the process.
pub(crate) const WORKER_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The termination signals, taken over from their default handling as soon as
/// this is created. As PID 1 of a container the process has no default
/// handling at all and would otherwise ignore them.
pub struct TerminationSignals {
    #[cfg(unix)]
    terminate: Signal,
    #[cfg(unix)]
    interrupt: Signal,
}

impl TerminationSignals {
    pub fn install() -> Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            terminate: signal(SignalKind::terminate())?,
            #[cfg(unix)]
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    /// Wait for the first termination signal.
    pub async fn recv(&mut self) {
        #[cfg(unix)]
        let name = tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        };
        #[cfg(not(unix))]
        let name = {
            let _ = tokio::signal::ctrl_c().await;
            "ctrl-c"
        };
        info!(signal = name, "shutdown requested");
    }
}
