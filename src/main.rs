use std::time::Duration;

use identity::{
    application::observability::{BusinessEvent, EventValue, event_sink},
    boot::{AppBuilder, AppResult, TerminationSignals, server},
    infrastructure::{AppState, config::AppConfig, observability},
    web::router,
};

#[tokio::main]
async fn main() -> AppResult<()> {
    let builder = AppBuilder::from_config()?.init_tracing()?;

    let mut signals = TerminationSignals::install()?;
    let started = tokio::select! {
        started = start(builder) => started,
        () = signals.recv() => {
            observability::shutdown(Duration::from_secs(5));
            return Ok(());
        }
    };
    let (state, config) = started?;

    let app = router::app_router(state.clone(), &config);
    let internal = router::internal_router(
        state.clone(),
        &config,
        state.services().workload_authenticator().clone(),
    );

    event_sink().emit(
        BusinessEvent::business("service.started")
            .outcome("success")
            .attribute(
                "environment",
                EventValue::Text(state.context().environment().as_str().to_owned()),
            ),
    );

    let result = server::start_servers(&state, &config, app, internal, signals).await;

    event_sink().emit(BusinessEvent::business("service.stopped").outcome("success"));
    observability::shutdown(Duration::from_secs(5));
    result
}

async fn start(builder: AppBuilder) -> AppResult<(AppState, AppConfig)> {
    builder
        .connect_database()
        .await?
        .init_i18n_and_templates()?
        .load_runtime_settings()
        .await?
        .build_services()?
        .ensure_pseudonymization_key()
        .await?
        .guard_installation()
        .await?
        .maybe_auto_install()
        .await?
        .build()
}
