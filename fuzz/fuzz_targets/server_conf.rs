//! The server's `.conf`, written by hand or by other tools: changing a device touches nothing else.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| oxiwg_server::fuzzing::edit(text));
