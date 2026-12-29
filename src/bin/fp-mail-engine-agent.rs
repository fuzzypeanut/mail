//! The binary of the Engine A agent (PRD 0093, order step 8). The program is `src/engine/a/agent/main.rs`, beside the
//! protocol it shares with Mail (`src/engine/a/wire.rs`); this file only gives it the place where Cargo finds a
//! second program.

#[path = "../engine/a/agent/main.rs"]
mod agent;

fn main() { agent::main() }
