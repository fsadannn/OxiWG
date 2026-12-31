//! Reads from a Linux TUN with segmentation offload, split into packets.
#![no_main]
#![allow(dead_code)]

#[path = "../../crates/platform-linux/src/offload.rs"]
mod offload;

use libfuzzer_sys::fuzz_target;
use offload::{VNET_HDR_LEN, VnetHdr, split};
use oxiwg_platform::PacketBatch;

fuzz_target!(|data: &[u8]| {
    let Some(header) = VnetHdr::parse(data) else {
        return;
    };
    let mut packet = data[VNET_HDR_LEN..].to_vec();
    let mut batch = PacketBatch::default();
    if split(header, &mut packet, &mut batch) {
        assert_eq!(batch.iter().map(<[u8]>::len).sum::<usize>(), batch.bytes());
    } else {
        assert!(batch.is_empty());
    }
});
