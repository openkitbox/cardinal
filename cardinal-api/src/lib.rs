//! Shared, runtime-free wire contracts for the Cardinal gateway and GUI.
//!
//! Nothing in this crate opens a database, performs HTTP, or touches the
//! relay. The optional `sqlx` feature exists only so the gateway can keep
//! deriving `FromRow` for the row types it owns here.

pub mod activity;
pub mod admin;
pub mod billing;
pub mod catalog;
pub mod helpers;
pub mod quota;
pub mod store;
pub mod trace;
pub mod wire;
