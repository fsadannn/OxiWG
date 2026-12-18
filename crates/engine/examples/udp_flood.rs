//! Sends UDP datagrams to an address as fast as one thread can, for a number of seconds;
//! needs no receiver. Used to push traffic through a tunnel in benchmarks.
//!
//! ```text
//! cargo run --release -p oxiwg-engine --example udp_flood -- <ip:port> [payload bytes] [secs]
//! ```

use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn main() {
    let mut args = std::env::args().skip(1);
    let dst = args.next().expect("destination ip:port");
    let len: usize = args.next().map_or(1380, |a| a.parse().expect("payload bytes"));
    let secs: u64 = args.next().map_or(10, |a| a.parse().expect("seconds"));
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind");
    socket.connect(&dst).expect("connect");
    let payload = vec![0x5a; len];
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut sent, mut errors) = (0u64, 0u64);
    while Instant::now() < end {
        for _ in 0..64 {
            if socket.send(&payload).is_ok() {
                sent += 1;
            } else {
                errors += 1;
            }
        }
    }
    println!("{{\"sent\":{sent},\"errors\":{errors},\"len\":{len},\"secs\":{secs}}}");
}
