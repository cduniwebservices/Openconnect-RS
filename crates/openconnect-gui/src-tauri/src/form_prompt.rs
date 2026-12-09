//! Bridges `libopenconnect`'s synchronous auth-form callback to an asynchronous frontend
//! dialog for extra credentials the stored username/password cannot answer (e.g. a
//! second factor such as a Microsoft MFA verification code).

use openconnect_core::events::FormTextPrompt;
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    time::Duration,
};

/// How long the connection waits for the user before giving up on the extra field.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);

/// Payload of the `vpnFormPrompt` event sent to the frontend.
#[derive(serde::Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FormPromptPayload {
    pub id: u64,
    pub server_name: String,
    pub field_name: String,
    pub field_label: Option<String>,
    pub masked: bool,
}

struct PendingPrompt {
    responder: SyncSender<Option<String>>,
}

pub struct ResolvedPrompt {
    responder: SyncSender<Option<String>>,
}

impl ResolvedPrompt {
    /// Unblock the waiting connection thread with the user's input.
    pub fn respond(self, value: Option<String>) {
        let _ = self.responder.send(value);
    }
}

#[derive(Default)]
pub struct FormPromptBroker {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, PendingPrompt>>,
}

impl FormPromptBroker {
    /// Register a prompt and block the calling (connection) thread until the frontend answers
    /// or [`PROMPT_TIMEOUT`] elapses. `emit` must deliver the payload to the frontend.
    ///
    /// Must only be called from a blocking thread (never from an async task).
    pub fn ask_blocking(
        &self,
        server_name: &str,
        prompt: &FormTextPrompt,
        emit: impl FnOnce(FormPromptPayload),
    ) -> Option<String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = sync_channel::<Option<String>>(1);

        match self.pending.lock() {
            Ok(mut pending) => {
                pending.insert(id, PendingPrompt { responder: tx });
            }
            Err(_) => return None,
        }

        emit(FormPromptPayload {
            id,
            server_name: server_name.to_string(),
            field_name: prompt.field_name.clone(),
            field_label: prompt.field_label.clone(),
            masked: prompt.is_masked,
        });

        let answer = rx.recv_timeout(PROMPT_TIMEOUT).ok().flatten();
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&id);
        }
        answer
    }

    /// Take the pending prompt `id` so the caller can hand the user's answer back.
    pub fn resolve(&self, id: u64) -> Option<ResolvedPrompt> {
        let prompt = self.pending.lock().ok()?.remove(&id)?;
        Some(ResolvedPrompt {
            responder: prompt.responder,
        })
    }
}
