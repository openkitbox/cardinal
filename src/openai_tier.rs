//! OpenAI-only service tier: pure decisions shared by route persistence,
//! upstream injection and variant pricing. This module owns no state and
//! performs no I/O — it only interprets strings, model IDs and advertised
//! capability lists given to it.

pub use cardinal_api::catalog::{OpenAiServiceTier, PUBLIC_API_ULTRAFAST_MODELS};
