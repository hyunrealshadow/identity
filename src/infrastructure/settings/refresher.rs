use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use identity_application::setting::runtime::RefreshableSetting;
use jiff::Timestamp;
use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Gauge, Histogram},
};
use rand::RngExt as _;
#[cfg(test)]
use tokio::{spawn, task::JoinHandle};
use tokio::{sync::watch, time};
use tracing::{Instrument as _, info, info_span, warn};

struct RefreshInstruments {
    total: Counter<u64>,
    duration: Histogram<f64>,
    consecutive_failures: Gauge<u64>,
    last_success_timestamp: Gauge<u64>,
}

static INSTRUMENTS: OnceLock<RefreshInstruments> = OnceLock::new();

fn instruments() -> &'static RefreshInstruments {
    INSTRUMENTS.get_or_init(|| {
        let meter = global::meter("identity.settings");
        RefreshInstruments {
            total: meter.u64_counter("identity.settings.refresh.total").build(),
            duration: meter
                .f64_histogram("identity.settings.refresh.duration")
                .with_unit("s")
                .build(),
            consecutive_failures: meter
                .u64_gauge("identity.settings.refresh.consecutive_failures")
                .build(),
            last_success_timestamp: meter
                .u64_gauge("identity.settings.refresh.last_success_timestamp")
                .with_unit("s")
                .build(),
        }
    })
}

fn record_refresh_metrics(
    target: &'static str,
    outcome: &'static str,
    seconds: f64,
    consecutive_failures: u64,
    last_success_timestamp: Option<u64>,
) {
    let instruments = instruments();
    let outcome_attrs = [
        KeyValue::new("target", target),
        KeyValue::new("outcome", outcome),
    ];
    let target_attr = [KeyValue::new("target", target)];
    instruments.total.add(1, &outcome_attrs);
    instruments.duration.record(seconds, &outcome_attrs);
    instruments
        .consecutive_failures
        .record(consecutive_failures, &target_attr);
    if let Some(timestamp) = last_success_timestamp {
        instruments
            .last_success_timestamp
            .record(timestamp, &target_attr);
    }
}

fn next_delay(interval: Duration, jitter: bool) -> Duration {
    if !jitter {
        return interval;
    }
    let factor = rand::rng().random_range(0.85_f64..=1.15_f64);
    interval.mul_f64(factor).max(Duration::from_millis(10))
}

pub struct SettingsRefresher {
    interval: Duration,
    settings: Vec<Arc<dyn RefreshableSetting>>,
    jitter: bool,
}

impl SettingsRefresher {
    #[must_use]
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            settings: Vec::new(),
            jitter: true,
        }
    }

    #[must_use]
    pub fn with_jitter(mut self, enabled: bool) -> Self {
        self.jitter = enabled;
        self
    }

    pub fn register<T>(&mut self, setting: Arc<T>)
    where
        T: RefreshableSetting + 'static,
    {
        self.settings.push(setting);
    }

    pub async fn run_until_shutdown(self, mut shutdown: watch::Receiver<bool>) {
        if self.settings.is_empty() || *shutdown.borrow() {
            return;
        }

        info!(
            refresh_interval_secs = self.interval.as_secs_f64(),
            setting_count = self.settings.len(),
            jitter = self.jitter,
            "starting settings refresh task"
        );

        let mut consecutive_failures = vec![0_u64; self.settings.len()];

        loop {
            let delay = next_delay(self.interval, self.jitter);
            tokio::select! {
                () = time::sleep(delay) => {}
                _ = shutdown.wait_for(|&stopped| stopped) => {
                    info!("stopping settings refresh task");
                    return;
                }
            }
            if *shutdown.borrow() {
                info!("stopping settings refresh task");
                return;
            }

            let round = info_span!(
                "settings.refresh.round",
                setting_count = self.settings.len(),
            );
            async {
                for (index, setting) in self.settings.iter().enumerate() {
                    if *shutdown.borrow() {
                        return;
                    }
                    let started = Instant::now();
                    let result = setting.refresh_value().await;
                    let seconds = started.elapsed().as_secs_f64();
                    match result {
                        Ok(()) => {
                            let previous_failures = consecutive_failures[index];
                            if previous_failures > 0 {
                                info!(
                                    key = setting.key(),
                                    previous_failures, "setting refresh recovered"
                                );
                            }
                            consecutive_failures[index] = 0;
                            let timestamp =
                                u64::try_from(Timestamp::now().as_second()).unwrap_or(0);
                            record_refresh_metrics(
                                setting.key(),
                                "success",
                                seconds,
                                0,
                                Some(timestamp),
                            );
                        }
                        Err(error) => {
                            consecutive_failures[index] =
                                consecutive_failures[index].saturating_add(1);
                            let failures = consecutive_failures[index];
                            warn!(
                                key = setting.key(),
                                consecutive_failures = failures,
                                error = %error,
                                "failed to refresh setting"
                            );
                            record_refresh_metrics(setting.key(), "error", seconds, failures, None);
                        }
                    }
                }
            }
            .instrument(round)
            .await;
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn spawn_with_shutdown(self, shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
        spawn(self.run_until_shutdown(shutdown))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use identity_application::{error::AppError, setting::runtime::RefreshableSetting};
    use tokio::{
        sync::watch,
        time::{sleep, timeout},
    };

    use super::SettingsRefresher;

    struct CountingRefreshableSetting {
        refresh_calls: Arc<AtomicUsize>,
        fail_first: bool,
    }

    #[async_trait]
    impl RefreshableSetting for CountingRefreshableSetting {
        fn key(&self) -> &'static str {
            "counting.setting"
        }

        async fn refresh_value(&self) -> Result<(), AppError> {
            let call = self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_first && call == 0 {
                return Err(AppError::internal(std::io::Error::other("transient error")));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn settings_refresher_ticks_registered_settings_and_stops_on_shutdown() {
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let mut refresher = SettingsRefresher::new(Duration::from_millis(10)).with_jitter(false);
        let setting = Arc::new(CountingRefreshableSetting {
            refresh_calls: refresh_calls.clone(),
            fail_first: false,
        });
        refresher.register(setting);

        let (stop, shutdown) = watch::channel(false);
        let handle = refresher.spawn_with_shutdown(shutdown);
        timeout(Duration::from_millis(250), async {
            while refresh_calls.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("settings refresher should tick at least once");

        stop.send(true).unwrap();
        timeout(Duration::from_millis(250), handle)
            .await
            .expect("settings refresher should exit promptly on shutdown")
            .expect("settings refresher task should not panic");

        assert!(refresh_calls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn settings_refresher_recovers_after_errors() {
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let mut refresher = SettingsRefresher::new(Duration::from_millis(10)).with_jitter(false);
        refresher.register(Arc::new(CountingRefreshableSetting {
            refresh_calls: refresh_calls.clone(),
            fail_first: true,
        }));

        let (stop, shutdown) = watch::channel(false);
        let handle = refresher.spawn_with_shutdown(shutdown);
        timeout(Duration::from_millis(300), async {
            while refresh_calls.load(Ordering::SeqCst) < 2 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("settings refresher should keep running after an error");

        stop.send(true).unwrap();
        timeout(Duration::from_millis(250), handle)
            .await
            .expect("settings refresher should exit cleanly on shutdown")
            .expect("settings refresher task should not panic");
    }
}
