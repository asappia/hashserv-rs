// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Attribute an HTTP request or WebSocket upgrade only at a trusted boundary.
use anyhow::{ensure, Context, Result};
use axum::http::HeaderMap;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

#[derive(Default)]
pub struct Proxies {
    networks: Vec<IpNet>,
    forwarded: bool,
}

impl Proxies {
    pub fn parse(list: &str, header: &str) -> Result<Self> {
        let mut networks = vec![];
        for entry in serde_json::from_str::<Vec<String>>(list)? {
            let net = match entry.parse::<IpAddr>() {
                Ok(ip) => IpNet::from(ip.to_canonical()),
                Err(_) => entry.parse::<IpNet>().context("invalid proxy address")?,
            };
            ensure!(
                net.prefix_len() != 0 && net.addr() == net.network(),
                "use a dedicated canonical proxy network"
            );
            networks.push(net);
        }
        let forwarded = match header {
            "x-real-ip" => false,
            "x-forwarded-for" => true,
            _ => anyhow::bail!("unsupported proxy header"),
        };
        Ok(Self {
            networks,
            forwarded,
        })
    }

    pub fn trusted(&self, peer: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|net| net.contains(&peer.to_canonical()))
    }

    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        if !self.trusted(peer) {
            return Some(peer.to_canonical());
        }
        let key = if self.forwarded {
            "x-forwarded-for"
        } else {
            "x-real-ip"
        };
        let mut values = headers.get_all(key).iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() || value.len() > 2048 {
            return None;
        }
        if !self.forwarded {
            return Some(value.parse::<IpAddr>().ok()?.to_canonical());
        }
        // An ingress appends its peer. Stop at the first untrusted hop.
        // Application Gateway can include the TCP source port.
        for part in value.rsplit(',').take(16) {
            let item = part.trim();
            let ip = item
                .parse::<IpAddr>()
                .or_else(|_| item.parse::<SocketAddr>().map(|s| s.ip()))
                .ok()?
                .to_canonical();
            if !self.trusted(ip) {
                return Some(ip);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trust_is_explicit_and_applied_from_the_right() -> Result<()> {
        let p = Proxies::parse(r#"["10.4.0.0/24","2001:db8::1"]"#, "x-forwarded-for")?;
        let peer = "10.4.0.7".parse()?;
        let client = "192.0.2.2".parse()?;
        let mut h = HeaderMap::new();
        assert_eq!(p.client(peer, &h), None);
        let k = "x-forwarded-for";
        h.insert(k, "192.0.2.1, 192.0.2.2:123, 2001:db8::1".parse()?);
        assert_eq!(p.client(peer, &h), Some(client));
        let direct = "192.0.2.3".parse()?;
        assert_eq!(p.client(direct, &h), Some(direct));
        h.insert(k, "[2001:db8:1::3]:445".parse()?);
        assert_eq!(p.client(peer, &h), Some("2001:db8:1::3".parse()?));
        h.append(k, "192.0.2.2".parse()?);
        assert_eq!(p.client(peer, &h), None);
        for bad in ["10.4.0.5", "bad", "192.0.2.1,"] {
            h.insert(k, bad.parse()?);
            assert_eq!(p.client(peer, &h), None);
        }
        for bad in [
            r#"["0.0.0.0/0"]"#,
            r#"["::/0"]"#,
            r#"["invalid"]"#,
            r#"["10.2.0.3/16"]"#,
        ] {
            assert!(Proxies::parse(bad, k).is_err());
        }
        assert!(Proxies::parse("[]", "forwarded").is_err());
        Ok(())
    }
}
