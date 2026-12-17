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
            state: Arc::new(Mutex::new(Usage { pending, held })),
        }
    }

    fn charge(&self, bytes: usize) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.pending && bytes + state.held.num_permits() > PRE_AUTH {
            return Err(io::Error::other("login input limit"));
        }
        let permit = self
            .pool
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| io::Error::other("receive budget exhausted"))?;
        state.held.merge(permit);
        Ok(())
    }

    pub fn finish(&self, authorized: bool) {
        let mut state = self.state.lock().unwrap();
        if authorized {
            state.pending = false;
        }
        if !state.pending {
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
