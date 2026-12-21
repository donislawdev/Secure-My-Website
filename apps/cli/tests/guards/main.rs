//! Guards for the repository itself: they read its files, not the program's output.
//!
//! - `shape`: the ceilings on how long, branched and deep a function may be stay on.
//! - `layers`: which crate may use which, and what the engine may ask of the machine.
//! - `network`: every place that can reach a network, and what the window may reach.
//! - `unused`: public code nothing uses.
//! - `language`: English code and comments, plain punctuation, no invisible characters.
//!
//! What the program really sends is watched from outside, in `network_observer.rs`.
//!
//! Every guard reads code as text, so each has two proofs next to it: it finds a fault
//! written for it, and it says how much it read. A scan that reads nothing finds nothing
//! and looks the same as one that passes.

mod code;
mod language;
mod layers;
mod lexer;
mod network;
mod repository;
mod shape;
mod unused;
