//! Balance-step classification: how one prepaid balance reading relates to
//! the previous recorded one. This is the single rule shared by the balance
//! history store writer and the GUI live refresh, so both agree on what counts
//! as a change, a spend, or a top-up.

pub use cardinal_api::quota::{BalanceStep, classify};
