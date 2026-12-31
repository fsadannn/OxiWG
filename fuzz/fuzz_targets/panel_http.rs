//! Requests to the web panel, which any program on the server can send.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| oxiwg_server_panel::fuzzing::request(data));
