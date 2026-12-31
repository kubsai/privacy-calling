//! SecuCall backend library — exposes modules for integration tests and
//! for the binary target. The binary (`main.rs`) uses the same modules.

pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod handlers;
pub mod security;
pub mod state;
pub mod transport;
