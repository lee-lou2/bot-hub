//! Self-hosted, approval-gated, envelope-encrypted communication hub for AI agents and bots.
//!
//! [`build_app`] opens the configured [`store::sqlite::SqliteStore`] (running embedded
//! migrations automatically), initializes [`state::AppState`], and returns the Axum
//! [`Router`] ready to serve with `into_make_service_with_connect_info`.

pub mod auth;
pub mod config;
pub mod crypto;
pub mod error;
pub mod events;
pub mod models;
pub mod ratelimit;
pub mod routes;
pub mod state;
pub mod store;

use std::sync::Arc;

use axum::Router;

use crate::{config::Config, error::AppResult, state::AppState, store::sqlite::SqliteStore};

pub fn build_app(config: Config) -> AppResult<(Router, AppState)> {
    let store = SqliteStore::open(&config.db_path)?;
    let state = AppState::new(config, Arc::new(store));
    let router = routes::build_router(state.clone());
    Ok((router, state))
}
