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

/// Charge bytes below framing, including fragmented WS frames and TCP chunks.
/// The small unauthenticated allowance spans headers and all pre-login RPCs.
pub const PRE_AUTH: usize = 32 * 1024;
struct Usage {
    pending: bool,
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
                held,
                received: 0,
                started: None,
            })),
        }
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
        let permit = self
            .pool
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| io::Error::other("receive budget exhausted"))?;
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
}
