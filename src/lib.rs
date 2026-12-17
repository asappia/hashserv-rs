// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! In-memory model of the core BitBake hash-equivalence rules.
//!
//! A task's first mapping survives a divergent report. An output can be
//! shared between tasks in one method. A read-only report observes output
//! equivalence without changing either index.
//!
//! Use this crate to test equivalence rules in a single process. The
//! [server](https://asappia.github.io/hashserv-rs/api/server/hashserv_rs/)
//! implements the network protocol, SQL storage and identity checks.
//!
//! # Two tasks, one output
//!
//! ```
//! use hashserv_rs::Store;
//!
//! let mut store = Store::default();
//! let first = "a".repeat(64);
//! let second = "b".repeat(64);
//! store.report("build", "task-a", "same-output", &first)?;
//! let winner = store.report("build", "task-b", "same-output", &second)?;
//! assert_eq!(winner, first);
//! assert_eq!(store.get("build", "task-b"), Some(first.as_str()));
//! assert!(!store.exists(&second));
//! # Ok::<(), hashserv_rs::InvalidUnihash>(())
//! ```

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

/// A candidate must contain exactly 64 lowercase hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidUnihash;

impl fmt::Display for InvalidUnihash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid unihash")
    }
}

impl std::error::Error for InvalidUnihash {}

fn validate(candidate: &str) -> Result<(), InvalidUnihash> {
    if candidate.len() == 64
        && candidate
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(InvalidUnihash)
    }
}

#[derive(Default)]
struct Method {
    tasks: HashMap<String, String>,
    outputs: HashMap<String, String>,
}

/// Compact, append-only model for comparing behavior against upstream.
/// Each method has independent task and output indexes. Use the server for
/// persistent data, metadata, deletion and garbage collection.
#[derive(Default)]
pub struct Store {
    methods: HashMap<String, Method>,
    known: HashSet<String>,
}

impl Store {
    /// Look up the canonical unihash for this method and task, if known.
    pub fn get(&self, method: &str, task: &str) -> Option<&str> {
        self.methods
            .get(method)?
            .tasks
            .get(task)
            .map(String::as_str)
    }

    /// Check whether any method has accepted this unihash as a winner.
    pub fn exists(&self, unihash: &str) -> bool {
        self.known.contains(unihash)
    }

    fn by_output(&self, method: &str, output: &str) -> Option<&str> {
        self.methods
            .get(method)?
            .outputs
            .get(output)
            .map(String::as_str)
    }

    /// Resolve by output and echo the candidate on a miss. The reader never
    /// consults the existing task mapping when the output is unknown.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUnihash`] on a malformed candidate, even on a hit.
    pub fn report_read_only(
        &self,
        method: &str,
        output: &str,
        candidate: &str,
    ) -> Result<String, InvalidUnihash> {
        validate(candidate)?;
        Ok(self
            .by_output(method, output)
            .unwrap_or(candidate)
            .to_owned())
    }

    /// Install a task mapping without recording output equivalence.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUnihash`] on a malformed candidate, even on a hit.
    pub fn report_equiv(
        &mut self,
        method: &str,
        task: &str,
        candidate: &str,
    ) -> Result<String, InvalidUnihash> {
        validate(candidate)?;
        let index = self.methods.entry(method.to_owned()).or_default();
        let winner = index
            .tasks
            .entry(task.to_owned())
            .or_insert_with(|| candidate.to_owned());
        self.known.insert(winner.clone());
        Ok(winner.clone())
    }

    /// Canonicalize a writer report. The existing task wins even if the
    /// incoming output was first observed under a different task.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUnihash`] on a malformed candidate, even on a hit.
    pub fn report(
        &mut self,
        method: &str,
        task: &str,
        output: &str,
        candidate: &str,
    ) -> Result<String, InvalidUnihash> {
        validate(candidate)?;
        let index = self.methods.entry(method.to_owned()).or_default();
        let preferred = index
            .outputs
            .get(output)
            .map(String::as_str)
            .unwrap_or(candidate);
        let winner = index
            .tasks
            .entry(task.to_owned())
            .or_insert_with(|| preferred.to_owned())
            .clone();
        index
            .outputs
            .entry(output.to_owned())
            .or_insert_with(|| winner.clone());
        self.known.insert(winner.clone());
        Ok(winner)
    }
}

#[cfg(test)]
#[path = "model/tests.rs"]
mod tests;
