extern crate identity_application as application;
extern crate identity_domain as domain;
extern crate self as infrastructure;

mod assets;
pub mod auth;
pub mod config;
pub mod context;
pub mod crypto;
pub mod database;
pub mod email;
pub mod i18n;
pub mod jobs;
pub mod key;
pub mod lifecycle;
pub mod observability;
pub mod openid_connect;
pub mod resources;
pub mod secret;
pub mod services;
pub mod settings;
pub mod state;
pub mod templates;

pub use context::AppContext;
pub use lifecycle::AppLifecycle;
pub use resources::AppResources;
pub use state::AppState;
