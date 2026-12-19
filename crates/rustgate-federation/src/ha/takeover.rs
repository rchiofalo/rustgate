// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Takes over outbound peers that no pod holds the claim on.
//!
//! A pod that shuts down releases its claims, which the claim watch reports
//! at once. A pod that crashes does not: its claims expire, and NATS sends no
//! event for that. [`Takeover`] therefore also sweeps: it looks up, at a
//! fixed interval, which of the peers this pod is not connected to have no
//! claim.
//!
//! Claiming and waiting happen without the manager's lock, which every
//! forwarded message needs. The lock is taken only to look peers up and to
//! start a connection.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use rustgate_core::PeerId;
use rustgate_core::masking::hash_cn;
use tokio::sync::RwLock;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, info, warn};

use super::claims::{ClaimEvents, ClaimManager};
use super::{ADOPT_DELAY_SECS, REFRESH_INTERVAL_SECS};
use crate::manager::{ClaimUse, FederationManager};

/// Time between sweeps. A sweep acts on a peer only when the one before also
/// found it unclaimed, so this must be longer than the refresh interval: a
/// connected pod whose claims expired while NATS was down then has time to
/// take them back.
const SWEEP_INTERVAL: Duration = Duration::from_secs(REFRESH_INTERVAL_SECS + 5);

/// A peer this pod has claimed and will connect to once `ready`.
struct Pending {
    fencing_token: u64,
    ready: Instant,
}

/// The HA takeover task: connects this pod to peers no pod holds the claim
/// on, and disconnects it from peers whose claim it lost.
pub struct Takeover {
    events: ClaimEvents,
    sweep_interval: Duration,
    settle: Duration,
    pending: HashMap<PeerId, Pending>,
    /// Peers the last sweep found unclaimed.
    unclaimed: HashSet<PeerId>,
    /// Peers whose id can never be claimed, already warned about.
    unclaimable: HashSet<PeerId>,
}

impl std::fmt::Debug for Takeover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Takeover")
            .field("claims", &self.events.claims)
            .field("sweep_interval", &self.sweep_interval)
            .field("settle", &self.settle)
            .finish_non_exhaustive()
    }
}

impl Takeover {
    /// The takeover task for `manager`.
    ///
    /// `None` outside HA mode, before `start()`, and on every call after the
    /// first. The caller spawns [`Takeover::run`]; without it, a peer left
    /// behind by another pod is never connected to.
    pub fn for_manager(manager: &mut FederationManager) -> Option<Self> {
        Some(Self {
            events: manager.take_claim_events()?,
            sweep_interval: SWEEP_INTERVAL,
            settle: Duration::from_secs(ADOPT_DELAY_SECS),
            pending: HashMap::new(),
            unclaimed: HashSet::new(),
            unclaimable: HashSet::new(),
        })
    }

    /// Change the time between sweeps and the time between claiming a peer
    /// and connecting to it. The defaults are 15 and 30 seconds.
    #[must_use]
    pub fn with_timing(mut self, sweep_interval: Duration, settle: Duration) -> Self {
        self.sweep_interval = sweep_interval;
        self.settle = settle;
        self
    }

    /// Run until the claim manager stops.
    pub async fn run(mut self, manager: Arc<RwLock<FederationManager>>) {
        let mut sweep = tokio::time::interval(self.sweep_interval);
        sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let next_ready = self.pending.values().map(|p| p.ready).min();
            tokio::select! {
                () = self.events.claims.stopped() => {
                    debug!("HA takeover task shutting down");
                    return;
                }
                Some(peer_id) = self.events.lost.recv() => self.disconnect_lost(&manager, &peer_id).await,
                Some(peer_id) = self.events.available.recv() => self.claim(&manager, peer_id).await,
                _ = sweep.tick() => self.sweep(&manager).await,
                () = sleep_until(next_ready) => self.connect_ready(&manager).await,
            }
        }
    }

    /// Disconnect a peer whose claim this pod lost, unless it has claimed it
    /// again since.
    async fn disconnect_lost(&mut self, manager: &RwLock<FederationManager>, peer_id: &PeerId) {
        if self.events.claims.is_owner(peer_id).await {
            return;
        }
        warn!(peer_id = %peer_id, "lost claim, disconnecting peer");
        let _ = self.pending.remove(peer_id);
        manager.write().await.disconnect_peer(peer_id).await;
    }

    /// Claim the peers that this sweep and the last one found unclaimed.
    async fn sweep(&mut self, manager: &RwLock<FederationManager>) {
        let unconnected = manager.read().await.unconnected_peers();
        let claimed = if unconnected.is_empty() {
            HashSet::new()
        } else {
            match self.events.claims.claimed_by_any_pod().await {
                Ok(claimed) => claimed,
                Err(e) => {
                    debug!(error = %e, "could not look for unclaimed peers");
                    // What was seen before an outage says nothing after it.
                    self.unclaimed.clear();
                    return;
                }
            }
        };
        let unclaimed: HashSet<PeerId> = unconnected
            .into_iter()
            .filter(|id| !claimed.contains(id.as_str()))
            .collect();
        self.unclaimable.retain(|id| unclaimed.contains(id));
        let twice: Vec<PeerId> = unclaimed.intersection(&self.unclaimed).cloned().collect();
        self.unclaimed = unclaimed;
        for peer_id in twice {
            self.claim(manager, peer_id).await;
        }
    }

    /// Claim `peer_id` if this pod could connect to it, and connect once the
    /// settling time has passed.
    async fn claim(&mut self, manager: &RwLock<FederationManager>, peer_id: PeerId) {
        if self.pending.contains_key(&peer_id)
            || self.unclaimable.contains(&peer_id)
            || !manager.read().await.can_take_over(&peer_id)
        {
            return;
        }
        match self.events.claims.claim(&peer_id).await {
            Ok(Some(fencing_token)) => {
                let wait = self.settle + ClaimManager::adoption_jitter().min(self.settle / 4);
                info!(
                    peer_id = %hash_cn(peer_id.as_str()),
                    fence = fencing_token,
                    wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "claimed an unclaimed peer, connecting after the settling time"
                );
                let ready = Instant::now() + wait;
                let _ = self.pending.insert(
                    peer_id,
                    Pending {
                        fencing_token,
                        ready,
                    },
                );
            }
            Ok(None) => {}
            Err(e) if e.is_claim_store_outage() => {
                debug!(peer_id = %hash_cn(peer_id.as_str()), error = %e, "could not claim peer");
            }
            Err(e) => {
                warn!(peer_id = %peer_id, error = %e, "peer can never be claimed");
                let _ = self.unclaimable.insert(peer_id);
            }
        }
    }

    /// Connect to the claimed peers whose settling time has passed.
    async fn connect_ready(&mut self, manager: &RwLock<FederationManager>) {
        let now = Instant::now();
        let ready: Vec<(PeerId, Pending)> =
            self.pending.extract_if(|_, p| p.ready <= now).collect();
        for (peer_id, pending) in ready {
            let used = manager
                .write()
                .await
                .connect_claimed(&peer_id, pending.fencing_token)
                .await;
            let release = match used {
                Ok(ClaimUse::Connected) => {
                    info!(peer_id = %hash_cn(peer_id.as_str()), "peer taken over");
                    false
                }
                Ok(ClaimUse::Lost) => {
                    info!(
                        peer_id = %hash_cn(peer_id.as_str()),
                        "claim lost while waiting to take the peer over"
                    );
                    false
                }
                Ok(ClaimUse::NotWanted) => true,
                Err(e) => {
                    warn!(peer_id = %peer_id, error = %e, "failed to take peer over");
                    true
                }
            };
            if release && let Err(e) = self.events.claims.release(&peer_id).await {
                warn!(peer_id = %peer_id, error = %e, "failed to release claim");
            }
        }
    }
}

/// Sleep until `deadline`, or forever without one.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
