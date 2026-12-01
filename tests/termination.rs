//! Termination of the running process: signals, request draining and the
//! startup lock. The signal is sent to this test process, so this file stays
//! a test binary of its own.

use std::{process::Command, sync::Arc, time::Duration};

use identity_boot::{TerminationSignals, server::serve_with_shutdown};
use identity_infrastructure::lifecycle::AppLifecycle;
use salvo::{Listener, Router, Service, conn::TcpListener, handler};
use tokio::time::{sleep, timeout};

#[handler]
async fn slow() -> &'static str {
    sleep(Duration::from_millis(500)).await;
    "finished"
}

#[tokio::test(flavor = "multi_thread")]
async fn a_termination_signal_drains_open_requests_and_stops_the_listener() {
    let mut signals = TerminationSignals::install().unwrap();
    let acceptor = TcpListener::new("127.0.0.1:0").try_bind().await.unwrap();
    let address = salvo::conn::Acceptor::holdings(&acceptor)[0]
        .local_addr
        .to_string()
        .trim_start_matches("socket://")
        .to_owned();
    let lifecycle = Arc::new(AppLifecycle::new());
    let server = tokio::spawn(serve_with_shutdown(
        acceptor,
        Service::new(Router::new().get(slow)),
        Arc::clone(&lifecycle),
    ));
    let url = format!("http://{address}/");
    let request = tokio::spawn({
        let url = url.clone();
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    });
    sleep(Duration::from_millis(150)).await;

    let status = Command::new("kill")
        .args(["-TERM", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    timeout(Duration::from_secs(5), signals.recv())
        .await
        .expect("the process handles SIGTERM");
    assert!(!lifecycle.shutdown_requested());
    lifecycle.request_shutdown();

    assert_eq!(request.await.unwrap(), "finished");
    timeout(Duration::from_secs(5), server)
        .await
        .expect("the listener stops")
        .unwrap()
        .unwrap();
    assert!(reqwest::get(url).await.is_err());
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn instances_starting_together_hold_the_startup_lock_one_at_a_time() {
    use identity_infrastructure::{
        config::DatabaseConfig, database::session_lock::acquire_startup_lock,
    };

    let config = DatabaseConfig {
        uri: std::env::var("IDENTITY_TEST_DATABASE_URL")
            .expect("explicit test database URL required"),
        connect_timeout: 5_000,
        ..DatabaseConfig::default()
    };
    let first = acquire_startup_lock(&config).await.unwrap();
    let waiting = tokio::spawn({
        let config = config.clone();
        async move { acquire_startup_lock(&config).await.unwrap() }
    });
    sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished());

    first.release().await.unwrap();
    timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the waiting instance proceeds")
        .unwrap()
        .release()
        .await
        .unwrap();
}
