// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! OEHASHEQUIV 1.1 framing for Unix, TCP and WebSocket connections.
//!
//! Line transports can split large JSON replies into UTF-8 chunks. WebSockets
//! carry one text message at a time. Streaming RPCs switch to plain text until
//! the peer sends `END` or an empty line.

use crate::limits::{Budget, Metered};
use anyhow::{bail, ensure, Context, Result};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
};
use tokio_tungstenite::{
    accept_async_with_config, connect_async,
    tungstenite::{protocol::WebSocketConfig, Error, Message},
};
use tokio_util::codec::{Framed, LinesCodec};

const MAX: usize = 16 * 1024 * 1024;
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
trait Web: Stream<Item = Result<Message, Error>> + Sink<Message, Error = Error> + Unpin + Send {}
impl<T: Stream<Item = Result<Message, Error>> + Sink<Message, Error = Error> + Unpin + Send> Web
    for T
{
}
enum Transport {
    Lines(Framed<Box<dyn Io>, LinesCodec>),
    Web(Box<dyn Web>),
}
/// One bidirectional transport with JSON and plain-text modes.
pub struct Wire(Transport, Option<Budget>);
impl Wire {
    pub async fn bounded<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        io: T,
        ws: bool,
        budget: Budget,
    ) -> Result<Self> {
        let mut wire = Self::accept(Metered(io, budget.clone()), ws).await?;
        wire.1 = Some(budget);
        Ok(wire)
    }

    pub fn finish(&self, authorized: bool) {
        if let Some(budget) = &self.1 {
            budget.finish(authorized);
        }
    }

    /// Wrap a server stream, upgrading to WebSocket when requested.
    pub async fn accept<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        io: T,
        ws: bool,
    ) -> Result<Self> {
        let transport = if ws {
            let cfg = WebSocketConfig::default()
                .read_buffer_size(8192)
                .write_buffer_size(8192)
                .max_message_size(Some(MAX))
                .max_frame_size(Some(MAX));
            Transport::Web(Box::new(accept_async_with_config(io, Some(cfg)).await?))
        } else {
            Transport::Lines(Framed::new(
                Box::new(io),
                LinesCodec::new_with_max_length(65536),
            ))
        };
        Ok(Self(transport, None))
    }
    /// Open an upstream transport, exchange headers and optionally authenticate.
    pub async fn connect(opt: &crate::Options) -> Result<Self> {
        let addr = opt.upstream.as_deref().context("missing upstream")?;
        let mut w = if let Some(path) = addr.strip_prefix("unix://") {
            Self::accept(UnixStream::connect(path).await?, false).await?
        } else if addr.starts_with("ws://") || addr.starts_with("wss://") {
            Self(Transport::Web(Box::new(connect_async(addr).await?.0)), None)
        } else {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Self::accept(stream, false).await?
        };
        w.send("OEHASHEQUIV 1.1").await?;
        w.send("needs-headers: false").await?;
        w.send("").await?;
        if let Some(name) = &opt.upstream_user {
            w.write(&json!({"auth":{"username":name,"token":opt.upstream_token}}))
                .await?;
            ensure!(
                w.read().await?["result"] == true,
                "upstream authentication failed"
            );
        }
        Ok(w)
    }
    /// Check the protocol version and respond to the optional header request.
    pub async fn handshake(&mut self) -> Result<()> {
        ensure!(self.recv().await? == "OEHASHEQUIV 1.1", "bad greeting");
        let mut reply = false;
        for _ in 0..64 {
            let line = self.recv().await?;
            if line.is_empty() {
                if reply {
                    self.send("").await?;
                }
                return Ok(());
            }
            let (k, v) = line.split_once(':').context("invalid header")?;
            if k.eq_ignore_ascii_case("needs-headers") {
                reply = v.trim() == "true";
            }
        }
        bail!("too many headers")
    }
    /// Read one line or WebSocket text message, skipping WebSocket control pings and pongs.
    pub async fn recv(&mut self) -> Result<String> {
        if let Some(budget) = self.1.clone() {
            tokio::select! {
                biased;
                _ = budget.stalled() => bail!("incomplete request timed out"),
                r = self.receive() => r,
            }
        } else {
            self.receive().await
        }
    }

    async fn receive(&mut self) -> Result<String> {
        match &mut self.0 {
            Transport::Lines(lines) => Ok(lines.next().await.context("EOF")??),
            Transport::Web(ws) => loop {
                match ws.next().await.context("EOF")?? {
                    Message::Text(t) => {
                        ensure!(t.len() <= MAX, "frame too large");
                        return Ok(t.to_string());
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    _ => bail!("closed or invalid frame"),
                }
            },
        }
    }
    /// Write one raw streaming response or protocol header.
    pub async fn send(&mut self, s: &str) -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(30), self.transmit(s)).await?
    }

    async fn transmit(&mut self, s: &str) -> Result<()> {
        match &mut self.0 {
            Transport::Lines(lines) => lines.send(s.to_owned()).await?,
            Transport::Web(ws) => ws.send(Message::Text(s.into())).await?,
        }
        Ok(())
    }
    // Reject excessive structural work before allocating a serde_json tree.
    // Long strings (including signature metadata) are a single scalar.
    fn decode(text: &str, budget: Option<&Budget>) -> Result<Value> {
        let (mut quoted, mut escape, mut nodes) = (false, false, 0);
        for ch in text.bytes() {
            if escape {
                escape = false;
            } else if quoted && ch == b'\\' {
                escape = true;
            } else if ch == b'"' {
                quoted = !quoted;
            } else if !quoted && matches!(ch, b'[' | b'{' | b',' | b':') {
                nodes += 1;
                ensure!(nodes <= 4096, "too many JSON elements");
            }
        }
        if let Some(budget) = budget {
            budget.processing(text.len() + nodes * 128)?;
        }
        Ok(serde_json::from_str(text)?)
    }

    /// Decode a JSON request, reassembling line-based chunks when necessary.
    pub async fn read(&mut self) -> Result<Value> {
        let v = Self::decode(&self.recv().await?, self.1.as_ref())?;
        if matches!(self.0, Transport::Lines(_)) && v.get("chunk-stream").is_some() {
            let mut body = String::new();
            loop {
                let s = self.recv().await?;
                if s.is_empty() {
                    break;
                }
                ensure!(body.len() + s.len() <= MAX, "request too large");
                body.push_str(&s);
            }
            Self::decode(&body, self.1.as_ref())
        } else {
            Ok(v)
        }
    }
    /// Serialize JSON, preserving UTF-8 and trailing whitespace across chunk boundaries.
    pub async fn write(&mut self, v: &Value) -> Result<()> {
        let text = serde_json::to_string(v)?;
        ensure!(text.len() <= MAX, "reply too large");
        if matches!(self.0, Transport::Lines(_)) && text.len() >= 32767 {
            self.send(r#"{"chunk-stream":null}"#).await?;
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let mut n = 32766.min(rest.len());
                while !rest.is_char_boundary(n) {
                    n -= 1;
                }
                // StreamConnection.recv() strips trailing whitespace in Python.
                // Compact JSON only contains literal whitespace inside strings.
                let part = &rest[..n];
                if let Some(last) = part.chars().next_back().filter(|c| c.is_whitespace()) {
                    let escaped = format!("{}\\u{:04x}", &part[..n - last.len_utf8()], last as u32);
                    self.send(&escaped).await?;
                } else {
                    self.send(part).await?;
                }
                rest = &rest[n..];
            }
            self.send("").await
        } else {
            self.send(&text).await
        }
    }
}

#[cfg(test)]
mod tests;
