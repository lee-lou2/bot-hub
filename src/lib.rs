//! Self-hosted, approval-gated, envelope-encrypted hub for AI agents and bots.

pub mod auth;
pub mod config;
pub mod crypto;
pub mod error;
pub mod events;
pub mod media;
pub mod models;
pub mod ratelimit;
pub mod routes;
pub mod state;
pub mod store;

use std::{sync::Arc, time::Duration};

use axum::Router;

use crate::{
    config::Config, error::AppResult, media::MediaStore, state::AppState,
    store::sqlite::SqliteStore,
};

pub fn build_app(config: Config) -> AppResult<(Router, AppState)> {
    let store = SqliteStore::open(&config.db_path)?;
    let media = MediaStore::new(
        config.media_dir.clone(),
        config.max_concurrent_transfers,
        config.max_concurrent_transfers_per_bot,
        Duration::from_secs(config.transfer_idle_timeout_secs),
    )?;
    let state = AppState::new(config, Arc::new(store), Arc::new(media));
    let router = routes::build_router(state.clone());
    Ok((router, state))
}
