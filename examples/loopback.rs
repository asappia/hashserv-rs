// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Single-client protocol fixture. No credentials or external interfaces.
//! Exits when its one loopback client disconnects.
#![forbid(unsafe_code)]

use hashserv_model::Store;
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid fixture request")
}

fn line(input: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut s = String::new();
    if input.take(65536).read_line(&mut s)? == 0 {
        return Ok(None);
    }
    if !s.ends_with('\n') {
        return Err(invalid());
    }
    Ok(Some(s.trim_end().to_owned()))
}

fn required(input: &mut impl BufRead) -> io::Result<String> {
    line(input)?.ok_or_else(invalid)
}

fn main() -> io::Result<()> {
    let read_only = match std::env::args().nth(1).as_deref() {
        None => true,
        Some("--writer") => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected --writer or no argument",
            ))
        }
    };
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    println!("{}", listener.local_addr()?);
    io::stdout().flush()?;
    let (mut output, _) = listener.accept()?;
    drop(listener);
    output.set_read_timeout(Some(Duration::from_secs(30)))?;
    output.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut input = BufReader::new(output.try_clone()?);
    if required(&mut input)? != "OEHASHEQUIV 1.1" {
        return Err(invalid());
    }
    let mut reply_headers = false;
    for i in 0..=32 {
        let h = required(&mut input)?;
        if h.is_empty() {
            break;
        }
        if i == 32 {
            return Err(invalid());
        }
        let (k, v) = h.split_once(':').ok_or_else(invalid)?;
        if k.eq_ignore_ascii_case("needs-headers") {
            reply_headers = v.trim() == "true";
        }
    }
    if reply_headers {
        writeln!(output)?;
    }

    let mut db = Store::default();
    while let Some(raw) = line(&mut input)? {
        let value: Value = serde_json::from_str(&raw).map_err(|_| invalid())?;
        let fields = value
            .as_object()
            .filter(|m| m.len() == 1)
            .ok_or_else(invalid)?;
        let (name, data) = fields.iter().next().ok_or_else(invalid)?;
        let field = |key: &str| data.get(key).and_then(Value::as_str).ok_or_else(invalid);
        let reply = match name.as_str() {
            "ping" => json!({"alive": true}),
            "get" if data.get("all").and_then(Value::as_bool) != Some(true) => {
                let (m, t) = (field("method")?, field("taskhash")?);
                match db.get(m, t) {
                    Some(u) => json!({"method":m, "taskhash":t, "unihash":u}),
                    None => Value::Null,
                }
            }
            "get-stream" | "exists-stream" => {
                writeln!(output, "\"ok\"")?;
                loop {
                    let query = required(&mut input)?;
                    if query == "END" || query.is_empty() {
                        break;
                    }
                    if name == "get-stream" {
                        let mut parts = query.split_whitespace();
                        let method = parts.next().ok_or_else(invalid)?;
                        let task = parts.next().ok_or_else(invalid)?;
                        if parts.next().is_some() {
                            return Err(invalid());
                        }
                        writeln!(output, "{}", db.get(method, task).unwrap_or(""))?;
                    } else {
                        writeln!(output, "{}", db.exists(&query))?;
                    }
                }
                writeln!(output, "ok")?;
                continue;
            }
            "report" | "report-equiv" => {
                let (m, t, u) = (field("method")?, field("taskhash")?, field("unihash")?);
                let answer = match (name.as_str(), read_only) {
                    ("report-equiv", true) => break,
                    ("report-equiv", false) => db.report_equiv(m, t, u),
                    (_, true) => db.report_read_only(m, field("outhash")?, u),
                    (_, false) => db.report(m, t, field("outhash")?, u),
                };
                match answer {
                    Ok(winner) => json!({"method":m, "taskhash":t, "unihash":winner}),
                    Err(error) => {
                        let msg = json!({"invoke-error":{"message":error.to_string()}});
                        writeln!(output, "{msg}")?;
                        break;
                    }
                }
            }
            _ => break,
        };
        writeln!(output, "{reply}")?;
    }
    Ok(())
}
