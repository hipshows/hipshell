pub mod backend;
pub mod commands;
pub mod config;
pub mod finalshell;
pub mod i18n;
pub mod mcp;
pub mod model;
pub mod transfer;
#[cfg(feature = "desktop")]
mod fonts;
#[cfg(feature = "desktop")]
mod native_drop;
#[cfg(feature = "desktop")]
pub mod ui;
#[cfg(feature = "desktop")]
mod view_state;
