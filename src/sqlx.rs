// SPDX-FileCopyrightText: 2026 Alessandro Sappia
// SPDX-License-Identifier: GPL-2.0-only
//! Minimal SQLx facade for the two supported database drivers. The pinned
//! 0.8.6 components use the same Any driver implementation as the umbrella
//! crate, without resolving the unused MySQL and macro packages.

pub use sqlx_core::{
    any::{Any, AnyConnection, AnyPool},
    error::Error,
    query::query,
    query_scalar::query_scalar,
    row::Row,
    transaction::Transaction,
};

pub mod any {
    pub use sqlx_core::any::AnyPoolOptions;
    use std::sync::Once;

    pub fn install_default_drivers() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            sqlx_core::any::driver::install_drivers(&[
                sqlx_postgres::any::DRIVER,
                sqlx_sqlite::any::DRIVER,
            ])
            .expect("database drivers already installed")
        });
    }
}
