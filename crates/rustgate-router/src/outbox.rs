// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The outbound side of a session: what it must send before live
//! traffic, then its live channels.
//!
//! A newly registered session gets a [`SessionBacklog`] from
//! [`Router::session_backlog`](crate::Router::session_backlog): its
//! offline queue and the cached positions it may see. Its write loop
//! reads from a [`SessionOutbox`], which hands out the backlog first and
//! then the session's priority and normal channels.
//!
//! While the backlog is being written, the outbox keeps moving live
//! messages out of the channels into a buffer of up to
//! [`LIVE_BUFFER_DURING_BACKLOG`] messages, so a long backlog does not
//! fill the channels and trip the slow-consumer breaker. Each sweep takes
//! waiting priority messages before normal ones, as the write loops always
//! have; the buffer goes out after the backlog.
//!
//! The queue removes messages when it is drained, not when they are
//! written. A session that ends or is disconnected partway through its
//! backlog loses the queued messages it had not written yet; the outbox
//! logs how many.

use std::collections::VecDeque;
use std::sync::Arc;

use rustgate_core::masking::hash_cn;
use rustgate_core::message::RoutableMessage;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tracing::warn;

use crate::router::{PendingAudit, PendingDelivery, RoutedMessage};

/// Live messages a session holds while it writes its backlog. Past this
/// the channels fill and the slow-consumer breaker applies as usual.
/// Each held message keeps its admission-control permit, so the global and
/// per-tenant queued-bytes limits still count it.
pub const LIVE_BUFFER_DURING_BACKLOG: usize = 256;

/// What a newly registered session must send before live traffic: its
/// offline queue, then the cached positions it may see.
#[derive(Debug, Default)]
pub struct SessionBacklog {
    pub(crate) queued: Vec<PendingDelivery>,
    pub(crate) positions: Vec<PendingDelivery>,
    /// The session's CN, for the log line if queued messages go unwritten.
    pub(crate) cn: Option<Arc<str>>,
}

impl SessionBacklog {
    /// A backlog of already-filtered deliveries, treated as queued
    /// messages.
    pub fn from_deliveries(deliveries: Vec<PendingDelivery>) -> Self {
        Self {
            queued: deliveries,
            positions: Vec::new(),
            cn: None,
        }
    }

    /// Number of messages in the backlog.
    pub fn len(&self) -> usize {
        self.queued.len() + self.positions.len()
    }

    /// Whether the backlog is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The messages in the order they will be written.
    pub fn messages(&self) -> impl Iterator<Item = &RoutableMessage> {
        self.queued
            .iter()
            .chain(&self.positions)
            .map(PendingDelivery::message)
    }
}

/// A message for the session to write.
#[derive(Debug)]
pub struct Outgoing {
    message: RoutedMessage,
    audit: PendingAudit,
}

impl Outgoing {
    /// The message to write.
    pub fn message(&self) -> &RoutableMessage {
        &self.message
    }

    /// Record that the message was written. Call only after a successful
    /// write; drop the value instead if the message was skipped.
    pub fn delivered(self) {
        self.audit.emit_on_delivered();
    }
}

/// The messages a session writes, in order: its backlog, then its live
/// channels. See the module docs.
pub struct SessionOutbox {
    /// Queued messages, then positions.
    backlog: VecDeque<PendingDelivery>,
    /// How many entries at the front of `backlog` came from the queue.
    queued_left: usize,
    live: VecDeque<RoutedMessage>,
    priority_rx: mpsc::Receiver<RoutedMessage>,
    normal_rx: mpsc::Receiver<RoutedMessage>,
    priority_open: bool,
    normal_open: bool,
    cn: Option<Arc<str>>,
}

impl std::fmt::Debug for SessionOutbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOutbox")
            .field("backlog", &self.backlog.len())
            .field("live", &self.live.len())
            .field("priority_open", &self.priority_open)
            .field("normal_open", &self.normal_open)
            .finish_non_exhaustive()
    }
}

impl SessionOutbox {
    /// An outbox over `backlog` and the receiving ends of the session's
    /// channels.
    pub fn new(
        backlog: SessionBacklog,
        priority_rx: mpsc::Receiver<RoutedMessage>,
        normal_rx: mpsc::Receiver<RoutedMessage>,
    ) -> Self {
        let queued_left = backlog.queued.len();
        Self {
            backlog: backlog
                .queued
                .into_iter()
                .chain(backlog.positions)
                .collect(),
            queued_left,
            live: VecDeque::new(),
            priority_rx,
            normal_rx,
            priority_open: true,
            normal_open: true,
            cn: backlog.cn,
        }
    }

    /// The next message to write, or `None` once both channels are closed
    /// and everything buffered has been handed out.
    ///
    /// Cancel-safe: it only waits on the channels, and only when the
    /// backlog and the live buffer are empty.
    pub async fn next(&mut self) -> Option<Outgoing> {
        if !self.backlog.is_empty() {
            self.buffer_live();
            if self.priority_rx.is_closed() && self.normal_rx.is_closed() {
                // Disconnected, shut down or tripped while writing the
                // backlog: stop writing it.
                self.discard_backlog();
            } else if let Some(delivery) = self.backlog.pop_front() {
                self.queued_left = self.queued_left.saturating_sub(1);
                let (message, audit) = delivery.into_parts();
                return Some(Outgoing {
                    message: Arc::new(message).into(),
                    audit,
                });
            }
        }
        if let Some(message) = self.live.pop_front() {
            return Some(Self::live_message(message));
        }
        loop {
            if !self.priority_open && !self.normal_open {
                return None;
            }
            tokio::select! {
                biased;
                m = self.priority_rx.recv(), if self.priority_open => match m {
                    Some(m) => return Some(Self::live_message(m)),
                    None => self.priority_open = false,
                },
                m = self.normal_rx.recv(), if self.normal_open => match m {
                    Some(m) => return Some(Self::live_message(m)),
                    None => self.normal_open = false,
                },
            }
        }
    }

    /// Stop accepting live messages, for a final flush. Messages already
    /// waiting can still be taken with [`Self::try_next_live`].
    pub fn close(&mut self) {
        self.priority_rx.close();
        self.normal_rx.close();
    }

    /// A live message that is already waiting, if any. Never returns the
    /// backlog.
    pub fn try_next_live(&mut self) -> Option<RoutedMessage> {
        if let Some(m) = self.live.pop_front() {
            return Some(m);
        }
        if let Ok(m) = self.priority_rx.try_recv() {
            return Some(m);
        }
        self.normal_rx.try_recv().ok()
    }

    fn live_message(message: RoutedMessage) -> Outgoing {
        Outgoing {
            message,
            audit: PendingAudit::none(),
        }
    }

    /// Move waiting live messages into the buffer, priority first, up to
    /// [`LIVE_BUFFER_DURING_BACKLOG`].
    fn buffer_live(&mut self) {
        while self.live.len() < LIVE_BUFFER_DURING_BACKLOG {
            let next = Self::try_take(&mut self.priority_rx, &mut self.priority_open)
                .or_else(|| Self::try_take(&mut self.normal_rx, &mut self.normal_open));
            match next {
                Some(m) => self.live.push_back(m),
                None => break,
            }
        }
    }

    fn try_take(rx: &mut mpsc::Receiver<RoutedMessage>, open: &mut bool) -> Option<RoutedMessage> {
        if !*open {
            return None;
        }
        match rx.try_recv() {
            Ok(m) => Some(m),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                *open = false;
                None
            }
        }
    }

    /// Drop what is left of the backlog, logging how many queued messages
    /// that loses.
    fn discard_backlog(&mut self) {
        if self.queued_left > 0 {
            warn!(
                session = ?self.cn.as_deref().map(hash_cn),
                lost = self.queued_left,
                "session ended before writing all of its queued messages; the rest are lost"
            );
        }
        self.queued_left = 0;
        self.backlog.clear();
    }
}

impl Drop for SessionOutbox {
    fn drop(&mut self) {
        self.discard_backlog();
    }
}
