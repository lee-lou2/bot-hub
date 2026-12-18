//! In-memory per-conversation broadcast bus backing Server-Sent Events (SSE).

use std::{collections::HashMap, sync::Mutex};

use serde::Serialize;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub event_type: String,
    pub id: String,
    pub data: serde_json::Value,
}

#[derive(Default)]
pub struct EventBus {
    channels: Mutex<HashMap<String, broadcast::Sender<LiveEvent>>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, conversation_id: &str) -> broadcast::Receiver<LiveEvent> {
        let mut map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let tx = map
            .entry(conversation_id.to_string())
            .or_insert_with(|| broadcast::channel(128).0);
        tx.subscribe()
    }

    pub fn publish(&self, conversation_id: &str, event: LiveEvent) {
        let mut map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(conversation_id) {
            if tx.receiver_count() == 0 {
                map.remove(conversation_id);
            } else {
                let _ = tx.send(event);
            }
        }
    }
}
