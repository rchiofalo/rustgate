// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Claims the outbound peers this pod is to connect to while it runs.
//!
//! A pod that shuts down releases its claims, which the claim watch reports
//! at once. A pod that crashes does not: its claims expire, and NATS sends no
//! event for that. [`Takeover`] therefore also sweeps: it looks up, at a
//! fixed interval, which of the peers this pod is not connected to have no
//! claim.
//!
//! It also claims peers that a reload added, and releases the claims of peers
//! that a reload removed or disabled.
//!
//! All of this waits for NATS without the manager's lock, which every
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
/// on, disconnects it from peers whose claim it lost, and claims and releases
/// peers after a reload.
pub struct Takeover {
    events: ClaimEvents,
    sweep_interval: Duration,
    settle: Duration,
    pending: HashMap<PeerId, Pending>,
    /// Peers the last sweep found unclaimed.
    unclaimed: HashSet<PeerId>,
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
    /// first. The caller spawns [`Takeover::run`]; without it, a peer added
    /// by a reload or left behind by another pod is never connected to, and
    /// the claims of removed peers are kept.
    pub fn for_manager(manager: &mut FederationManager) -> Option<Self> {
        Some(Self {
            events: manager.take_claim_events()?,
            sweep_interval: SWEEP_INTERVAL,
            settle: Duration::from_secs(ADOPT_DELAY_SECS),
            pending: HashMap::new(),
            unclaimed: HashSet::new(),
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
                () = self.events.lost.notified() => self.disconnect_unclaimed(&manager).await,
                () = self.events.reloaded.changed() => self.after_reload(&manager).await,
                Some(peer_id) = self.events.available.recv() => {
                    let _ = self.claim(&manager, peer_id, self.settling_time()).await;
                }
                _ = sweep.tick() => self.sweep(&manager).await,
                () = sleep_until(next_ready) => self.connect_ready(&manager).await,
            }
        }
    }

    /// Release the claims a reload left unneeded, and claim and connect to
    /// the peers it added.
    ///
    /// No pod was to connect to a new peer before, so there is no stale
    /// connection to wait for. If NATS cannot be reached that may change
    /// meanwhile, so the peer is then left to the sweeps.
    async fn after_reload(&mut self, manager: &RwLock<FederationManager>) {
        let new_peers = self.events.reloaded.take_new_peers();
        if !self.release_unwanted(manager).await {
            return;
        }
        for peer_id in new_peers {
            if !self.claim(manager, peer_id, Duration::ZERO).await {
                return;
            }
        }
    }

    /// Release the claims on peers this pod is neither connected to nor could
    /// connect to. Returns `false` if NATS could not be reached.
    async fn release_unwanted(&self, manager: &RwLock<FederationManager>) -> bool {
        // A peer that is settling is decided on when that is over: enabled
        // again before then, it must still wait.
        let claimed: Vec<PeerId> = self
            .held()
            .await
            .into_iter()
            .map(PeerId::new)
            .filter(|id| !self.pending.contains_key(id))
            .collect();
        if claimed.is_empty() {
            return true;
        }
        let unwanted = manager.read().await.unwanted_claims(claimed);
        self.release(&unwanted).await
    }

    /// Release the claims on `peers` and delete their registrations. Returns
    /// `false` if a claim could not be released.
    ///
    /// Both stop at the first failure, because every further request might
    /// wait for NATS again. The next sweep releases the other claims, and the
    /// other registrations expire.
    async fn release(&self, peers: &[PeerId]) -> bool {
        let mut released = peers.len();
        for (n, peer_id) in peers.iter().enumerate() {
            if let Err(e) = self.events.claims.release(peer_id).await {
                warn!(peer_id = %peer_id, error = %e, "failed to release claim");
                released = n;
                break;
            }
        }
        for peer_id in &peers[..released] {
            if let Err(e) = self.events.registry.withdraw(peer_id).await {
                debug!(error = %e, "registrations of released peers left to expire");
                break;
            }
        }
        released == peers.len()
    }

    /// Time to wait between claiming a peer another pod may have been
    /// connected to and connecting to it.
    fn settling_time(&self) -> Duration {
        self.settle + ClaimManager::adoption_jitter().min(self.settle / 4)
    }

    /// Disconnect every peer whose claim this pod does not hold.
    ///
    /// Looks at all of them, not at one named by an event, so that a loss
    /// cannot be missed, and decides under the lock, so that a peer a reload
    /// has just claimed again is kept.
    async fn disconnect_unclaimed(&mut self, manager: &RwLock<FederationManager>) {
        let held = self.held().await;
        self.pending.retain(|id, _| held.contains(id.as_str()));
        // The lock is taken for each peer in turn: disconnecting one may wait
        // for the disk, and there may be hundreds.
        let unclaimed = manager.read().await.unclaimed_clients().await;
        let mut disconnected = Vec::new();
        for peer_id in unclaimed {
            if manager
                .write()
                .await
                .disconnect_if_unclaimed(&peer_id)
                .await
            {
                disconnected.push(peer_id);
            }
        }
        for peer_id in &disconnected {
            if let Err(e) = self.events.registry.withdraw(peer_id).await {
                debug!(error = %e, "registrations of lost peers left to expire");
                return;
            }
        }
    }

    /// Ids of the peers whose claim this pod holds.
    async fn held(&self) -> HashSet<String> {
        self.events
            .claims
            .claimed_peers()
            .await
            .into_iter()
            .collect()
    }

    /// Claim the peers that this sweep and the last one found unclaimed.
    async fn sweep(&mut self, manager: &RwLock<FederationManager>) {
        self.disconnect_unclaimed(manager).await;
        if !self.release_unwanted(manager).await {
            self.unclaimed.clear();
            return;
        }

        let mut unclaimed: HashSet<PeerId> = manager
            .read()
            .await
            .unconnected_peers()
            .into_iter()
            .filter(|id| !self.pending.contains_key(id))
            .collect();
        if !unclaimed.is_empty() {
            let claimed = match self.events.claims.claimed_by_any_pod().await {
                Ok(claimed) => claimed,
                Err(e) => {
                    debug!(error = %e, "could not look for unclaimed peers");
                    // What was seen before an outage says nothing after it.
                    self.unclaimed.clear();
                    return;
                }
            };
            // A claim this pod holds without connecting or being about to is
            // of use to nobody.
            let held = self.held().await;
            unclaimed.retain(|id| !claimed.contains(id.as_str()) || held.contains(id.as_str()));
        }
        let twice: Vec<PeerId> = unclaimed.intersection(&self.unclaimed).cloned().collect();
        self.unclaimed = unclaimed;
        for peer_id in twice {
            if !self.claim(manager, peer_id, self.settling_time()).await {
                self.unclaimed.clear();
                return;
            }
        }
    }

    /// Claim `peer_id` if this pod could connect to it, and connect once
    /// `wait` has passed. Returns `false` if the claim store could not be
    /// reached.
    async fn claim(
        &mut self,
        manager: &RwLock<FederationManager>,
        peer_id: PeerId,
        wait: Duration,
    ) -> bool {
        if self.pending.contains_key(&peer_id) || !manager.read().await.can_take_over(&peer_id) {
            return true;
        }
        // A reload has just added it, which `after_reload` is about to handle.
        // This may be the event of this pod's own release of a peer that was
        // disabled and is enabled again, which needs no settling time.
        if !wait.is_zero() && self.events.reloaded.is_new(&peer_id) {
            return true;
        }
        match self.events.claims.claim(&peer_id).await {
            Ok(Some(fencing_token)) => {
                info!(
                    peer_id = %hash_cn(peer_id.as_str()),
                    fence = fencing_token,
                    wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "claimed a peer to connect to"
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
                return false;
            }
            Err(e) => {
                warn!(peer_id = %peer_id, error = %e, "peer can never be claimed");
            }
        }
        true
    }

    /// Connect to the claimed peers whose settling time has passed.
    async fn connect_ready(&mut self, manager: &RwLock<FederationManager>) {
        let now = Instant::now();
        let ready: Vec<(PeerId, Pending)> =
            self.pending.extract_if(|_, p| p.ready <= now).collect();
        let mut connected = Vec::new();
        let mut unused = Vec::new();
        for (peer_id, pending) in ready {
            let used = manager
                .write()
                .await
                .connect_claimed(&peer_id, pending.fencing_token)
                .await;
            match used {
                Ok(ClaimUse::Connected) => {
                    info!(peer_id = %hash_cn(peer_id.as_str()), "connected to claimed peer");
                    connected.push(peer_id);
                }
                Ok(ClaimUse::Lost) => info!(
                    peer_id = %hash_cn(peer_id.as_str()),
                    "claim lost while waiting to take the peer over"
                ),
                Ok(ClaimUse::NotWanted) => unused.push(peer_id),
                Err(e) => {
                    warn!(peer_id = %peer_id, error = %e, "failed to take peer over");
                    unused.push(peer_id);
                }
            }
        }
        // NATS may be slow to answer, so only now, when every peer that is
        // ready is connected, and without the lock.
        if !self.release(&unused).await {
            return;
        }
        for peer_id in &connected {
            if let Err(e) = self.events.registry.publish(peer_id).await {
                debug!(error = %e, "registrations left to the registry's refresh");
                return;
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
