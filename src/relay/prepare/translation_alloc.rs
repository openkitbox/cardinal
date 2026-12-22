use super::*;
use crate::translation::effort_dial::{Accepted, OffPolicy};
use serde_json::json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct CountingSystem;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

thread_local! {
    static BYTES: Cell<Option<usize>> = const { Cell::new(None) };
}

fn account(size: usize) {
    BYTES.with(|bytes| bytes.set(bytes.get().map(|total| total.saturating_add(size))));
}

unsafe impl GlobalAlloc for CountingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        account(size);
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[test]
#[ignore = "cargo test --lib translation_alloc -- --ignored --nocapture"]
fn three_candidates() {
    let payload = "x".repeat(1 << 20);
    for case in ["text", "tool", "synthetic"] {
        let message = if case == "text" {
            json!({"role":"user","content":payload})
        } else {
            let mut call = json!({"type":"tool_use","name":"write","input":{"data":payload}});
            if case == "tool" {
                call["id"] = json!("call_1");
            }
            json!({"role":"assistant","content":[call]})
        };
        let body = json!({"model":"source","max_tokens":256,"messages":[message]});
        let mut cache = ClientIr::default();
        let mut total = 0;
        for model in ["one", "two", "tri"] {
            let target = TargetView {
                protocol: ProtocolId::OpenAiChat,
                endpoint: "https://example.invalid/v1/chat/completions",
                stream_endpoint: None,
                upstream_model: model,
                kas_call: None,
                forced: &[],
                required: &[],
            };
            let tweaks = WireTweaks {
                skip: &[],
                fixups: ChatFixups::default(),
                supported_efforts: None,
                route_efforts: None,
                dial: EffortDial {
                    accepted: Accepted::Permissive,
                    off: OffPolicy::Wire("none"),
                },
                chat_dialect: protocol::openai_chat::ChatDialect::NATIVE,
                kiro_profile_arn: None,
                prompt_scope: None,
                cursor_max_mode: false,
            };
            BYTES.set(Some(0));
            let prepared = prepare_translated(
                &body,
                &mut cache,
                ProtocolId::AnthropicMessages,
                target.protocol,
                &target,
                false,
                tweaks,
            )
            .unwrap();
            let allocated = BYTES.replace(None).unwrap();
            total += allocated;
            let wire = std::str::from_utf8(&prepared.prepared.body).unwrap();
            eprintln!("{case} {model}: {allocated} cumulative={total}");
            let expected = if case == "text" {
                json!({"role":"user","content":payload})
            } else {
                let id = if case == "tool" {
                    "call_1"
                } else {
                    "call_00000000000000010010000b"
                };
                json!({"role":"assistant","content":"","tool_calls":[{
                    "type":"function","id":id,"function":{
                        "name":"write","arguments":format!(r#"{{"data":"{payload}"}}"#)
                    }
                }]})
            };
            let expected = json!({"max_tokens":256,"messages":[expected],"model":model});
            let expected_wire = serde_json::to_string(&expected).unwrap();
            assert!(wire == expected_wire, "{case} {model} wire mismatch");
        }
        assert!(total < 15 * payload.len(), "{case}: {total} bytes");
    }
}
