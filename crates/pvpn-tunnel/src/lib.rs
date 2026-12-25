//! F5 SSL VPN tunnel: PPP over TLS, without OpenConnect.
//!
//! 1. [`config::fetch`] reads the network access resource with the session cookie.
//! 2. [`session::connect`] opens `/myvpn` and negotiates PPP.
//! 3. [`session::Tunnel::run`] moves IP packets between the server and a device.

pub mod config;
pub mod error;
pub mod frame;
pub mod ppp;
pub mod session;

pub use config::TunnelConfig;
pub use error::TunnelError;
pub use ppp::Negotiated;
pub use session::{Tunnel, connect};
