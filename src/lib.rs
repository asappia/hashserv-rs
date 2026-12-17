//! In-memory model of the core BitBake hash-equivalence rules.
//!
//! A task's first mapping survives a divergent report. An output can be
//! shared between tasks in one method. A read-only report observes output
//! equivalence without changing either index.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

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
/// Persistent rows, metadata, deletion and garbage collection are separate work.
#[derive(Default)]
pub struct Store {
    methods: HashMap<String, Method>,
    known: HashSet<String>,
}

impl Store {
    pub fn get(&self, method: &str, task: &str) -> Option<&str> {
        self.methods
            .get(method)?
            .tasks
            .get(task)
            .map(String::as_str)
    }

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
