// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Process-wide admission and receive budgets. Permits follow the connection
//! or the current request, including cancellation and protocol errors.

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

/// Network peers share a bucket per IPv4 address or IPv6 /64.
pub fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
        v => v,
    }
}

#[derive(Default)]
struct Counts {
    pending: usize,
    peers: HashMap<Option<IpAddr>, usize>,
}

pub struct Admission {
    counts: Mutex<Counts>,
    capacity: usize,
    per_peer: usize,
    lifetime: Duration,
}

impl Admission {
    pub fn new(max: usize, per_peer: usize, lifetime: Duration) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::default(),
            capacity: (max / 4).clamp(1, 64),
            per_peer,
            lifetime,
        })
    }

    pub fn admit(self: &Arc<Self>, ip: Option<IpAddr>) -> Option<Pending> {
        let peer = ip.map(source);
        let mut state = self.counts.lock().unwrap();
        if state.pending >= self.capacity {
            return None;
        }
        let cap = if peer.is_some() {
            self.per_peer.min((self.capacity / 2).max(1))
        } else {
            self.capacity
        };
        let n = state.peers.entry(peer).or_default();
        if *n >= cap {
            return None;
        }
        *n += 1;
        state.pending += 1;
        Some(Pending {
            admission: self.clone(),
            peer,
            deadline: Instant::now() + self.lifetime,
        })
    }
}

pub struct Pending {
    admission: Arc<Admission>,
    peer: Option<IpAddr>,
    pub deadline: Instant,
}

impl Pending {
    /// Move a pre-upgrade ticket without releasing its global slot or deadline.
    pub fn attribute(&mut self, ip: IpAddr) -> io::Result<()> {
        let peer = Some(source(ip));
        let mut state = self.admission.counts.lock().unwrap();
        let cap = self
            .admission
            .per_peer
            .min((self.admission.capacity / 2).max(1));
        if state.peers.get(&peer).copied().unwrap_or(0) >= cap {
            return Err(io::Error::other("pending client limit"));
        }
        let n = state.peers.get_mut(&self.peer).unwrap();
        *n -= 1;
        if *n == 0 {
            state.peers.remove(&self.peer);
        }
        *state.peers.entry(peer).or_default() += 1;
        self.peer = peer;
        Ok(())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut state = self.admission.counts.lock().unwrap();
        state.pending -= 1;
        let n = state.peers.get_mut(&self.peer).unwrap();
        *n -= 1;
        if *n == 0 {
            state.peers.remove(&self.peer);
        }
    }
}

/// Live session and byte allowances shared by all credentials of a subject.
struct Entry {
    count: usize,
    pool: Arc<Semaphore>,
    replies: Arc<Semaphore>,
}
pub struct Accounts {
    sources: usize,
    entries: Mutex<HashMap<String, Entry>>,
    connections: usize,
    bytes: usize,
}
impl Accounts {
    pub fn new(total: usize, per_account: usize, bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::default(),
            sources: (total - total.div_ceil(4)).max(1),
            connections: per_account.min((total / 2).max(1)),
            bytes: (bytes - bytes.div_ceil(4)).max(1),
        })
    }

    fn acquire(self: &Arc<Self>, key: String) -> io::Result<Active> {
        let mut entries = self.entries.lock().unwrap();
        let cap = if key.starts_with("source:") {
            self.sources
        } else {
            self.connections
        };
        let entry = entries.entry(key.clone()).or_insert_with(|| Entry {
            count: 0,
            pool: Arc::new(Semaphore::new(self.bytes)),
            replies: Arc::new(Semaphore::new(1)),
        });
        if entry.count >= cap {
            return Err(io::Error::other("account session limit"));
        }
        entry.count += 1;
        let pool = entry.pool.clone();
        Ok(Active {
            accounts: self.clone(),
            replies: entry.replies.clone(),
            key,
            pool: pool.clone(),
            held: pool.clone().try_acquire_many_owned(0).unwrap(),
        })
    }
}
struct Active {
    replies: Arc<Semaphore>,
    accounts: Arc<Accounts>,
    key: String,
    pool: Arc<Semaphore>,
    held: OwnedSemaphorePermit,
}
impl Drop for Active {
    fn drop(&mut self) {
        let mut entries = self.accounts.entries.lock().unwrap();
        let count = &mut entries.get_mut(&self.key).unwrap().count;
        *count -= 1;
        if *count == 0 {
            entries.remove(&self.key);
        }
    }
}

/// Charge bytes below framing, including fragmented WS frames and TCP chunks.
/// The small unauthenticated allowance spans headers and all pre-login RPCs.
pub const PRE_AUTH: usize = 32 * 1024;
struct Usage {
    pending: bool,
    active: Option<Active>,
    source: Option<Active>,
    held: OwnedSemaphorePermit,
    received: usize,
    started: Option<Instant>,
}
#[derive(Clone)]
pub struct Budget {
    pool: Arc<Semaphore>,
    state: Arc<Mutex<Usage>>,
}
impl Budget {
    pub fn new(pool: Arc<Semaphore>, pending: bool) -> Self {
        let held = pool.clone().try_acquire_many_owned(0).unwrap();
        Self {
            pool,
            state: Arc::new(Mutex::new(Usage {
                pending,
                active: None,
                source: None,
                held,
                received: 0,
                started: None,
            })),
        }
    }

    pub fn bind_source(&self, accounts: &Arc<Accounts>, peer: IpAddr) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.source = Some(accounts.acquire(format!("source:{}", source(peer)))?);
        Ok(())
    }

    pub fn replies(&self) -> Option<Arc<Semaphore>> {
        self.state
            .lock()
            .unwrap()
            .active
            .as_ref()
            .map(|a| a.replies.clone())
    }

    pub fn assign(&self, accounts: &Arc<Accounts>, key: String) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.active.as_ref().is_none_or(|a| a.key != key) {
            state.active = Some(accounts.acquire(key)?);
        }
        Ok(())
    }

    fn charge(&self, bytes: usize) -> io::Result<()> {
        self.reserve(bytes, true)
    }

    /// Keep room for a decoded copy and structural nodes until dispatch ends.
    pub fn processing(&self, bytes: usize) -> io::Result<()> {
        self.reserve(bytes, false)
    }

    fn reserve(&self, bytes: usize, network: bool) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap();
        if network {
            if state.pending && bytes + state.received > PRE_AUTH {
                return Err(io::Error::other("login input limit"));
            }
            state.received += bytes;
            state.started.get_or_insert_with(Instant::now);
        }
        let amount = u32::try_from(bytes).map_err(io::Error::other)?;
        let permit = self
            .pool
            .clone()
            .try_acquire_many_owned(amount)
            .map_err(|_| io::Error::other("receive budget exhausted"))?;
        let Usage { active, source, .. } = &mut *state;
        for active in [active, source].into_iter().flatten() {
            let part = active
                .pool
                .clone()
                .try_acquire_many_owned(amount)
                .map_err(|_| io::Error::other("account receive limit"))?;
            active.held.merge(part);
        }
        state.held.merge(permit);
        Ok(())
    }

    /// Bound partial frames independently of the long idle wait between RPCs.
    pub async fn stalled(&self) {
        let span = Duration::from_secs(30);
        loop {
            let start = self.state.lock().unwrap().started;
            let deadline = start.unwrap_or_else(Instant::now) + span;
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }

    pub fn finish(&self, authorized: bool) {
        let mut state = self.state.lock().unwrap();
        if authorized {
            state.pending = false;
        }
        if !state.pending {
            let Usage { active, source, .. } = &mut *state;
            for active in [active, source].into_iter().flatten() {
                let n = active.held.num_permits();
                drop(active.held.split(n));
            }
            state.received = 0;
            state.started = None;
            let n = state.held.num_permits();
            drop(state.held.split(n));
        }
    }
}

pub struct Metered<T>(pub T, pub Budget);
impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let n = buf.filled().len() - start;
            if let Err(e) = self.1.charge(n) {
                buf.set_filled(start);
                return Poll::Ready(Err(e));
            }
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_slots_are_fair_and_returned_on_drop() {
        let admission = Admission::new(8, 8, Duration::from_secs(10));
        let peer = Some("192.0.2.1".parse().unwrap());
        let first = admission.admit(peer).unwrap();
        assert!(admission.admit(peer).is_none());
        let second = admission
            .admit(Some("2001:db8::1".parse().unwrap()))
            .unwrap();
        assert!(admission.admit(None).is_none());
        drop(first);
        assert!(admission
            .admit(Some("2001:db8::2".parse().unwrap()))
            .is_none());
        assert!(admission.admit(peer).is_some());
        drop(second);
        assert!(admission.counts.lock().unwrap().peers.is_empty());
    }

    #[test]
    fn byte_permits_span_fragments_and_survive_only_until_dispatch() {
        let pool = Arc::new(Semaphore::new(12));
        let a = Budget::new(pool.clone(), true);
        let b = Budget::new(pool.clone(), true);
        a.charge(4).unwrap();
        a.finish(false);
        a.charge(4).unwrap();
        assert!(b.charge(5).is_err());
        b.charge(4).unwrap();
        assert_eq!(pool.available_permits(), 0);
        a.finish(true);
        assert_eq!(pool.available_permits(), 8);
        a.charge(8).unwrap();
        a.finish(false);
        drop(b);
        assert_eq!(pool.available_permits(), 12);
    }

    #[test]
    fn accounts_share_memory_and_sessions_but_keep_a_reserve() -> io::Result<()> {
        let accounts = Accounts::new(4, 10, 100);
        let pool = Arc::new(Semaphore::new(100));
        let make = || Budget::new(pool.clone(), false);
        let (first, second, other) = (make(), make(), make());
        first.assign(&accounts, "alice".into())?;
        second.assign(&accounts, "alice".into())?;
        second.assign(&accounts, "alice".into())?;
        assert!(other.assign(&accounts, "alice".into()).is_err());
        other.assign(&accounts, "bob".into())?;
        first.charge(50)?;
        second.processing(25)?;
        assert!(second.charge(1).is_err());
        other.charge(25)?;
        first.finish(true);
        second.charge(50)?;
        drop((first, second, other));
        assert!(accounts.entries.lock().unwrap().is_empty());
        assert_eq!(pool.available_permits(), 100);
        Ok(())
    }

    #[test]
    fn a_shared_network_leaves_room_for_another_source() -> io::Result<()> {
        let accounts = Accounts::new(4, 2, 100);
        let pool = Arc::new(Semaphore::new(100));
        let make = |ip: &str, name: &str| -> io::Result<Budget> {
            let budget = Budget::new(pool.clone(), false);
            budget.bind_source(&accounts, ip.parse().unwrap())?;
            budget.assign(&accounts, name.into())?;
            Ok(budget)
        };
        let a = make("2001:db8::1", "a")?;
        let b = make("2001:db8::2", "b")?;
        let c = make("2001:db8::3", "c")?;
        assert!(make("2001:db8::4", "d").is_err());
        a.charge(40)?;
        b.processing(35)?;
        assert!(c.charge(1).is_err());
        let other = make("2001:db8:1::1", "d")?;
        other.charge(25)?;
        drop(a);
        let again = make("2001:db8::4", "e")?;
        again.charge(40)?;
        drop((b, c, other, again));
        assert_eq!(pool.available_permits(), 100);
        assert!(accounts.entries.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn upgrading_tickets_preserves_capacity_and_time() -> io::Result<()> {
        let a = Admission::new(16, 1, Duration::from_secs(10));
        let mut one = a.admit(None).unwrap();
        let mut two = a.admit(None).unwrap();
        let deadline = one.deadline;
        let ip = "192.0.2.1".parse().unwrap();
        one.attribute(ip)?;
        assert_eq!(one.deadline, deadline);
        assert!(two.attribute(ip).is_err());
        two.attribute("192.0.2.2".parse().unwrap())?;
        drop((one, two));
        assert!(a.counts.lock().unwrap().peers.is_empty());
        Ok(())
    }
}
