//! Frames from another program on the machine, read by the privileged service and by the window.
#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use oxiwg_ipc::{PROTOCOL_VERSION, Request, Response, recv, send};

fn check<T>(frame: &[u8], redacted: impl Fn(&T) -> T)
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    let message: T = match recv(&mut Cursor::new(frame)) {
        Ok(m) => m,
        Err(_) => return,
    };
    let _ = format!("{:?}", redacted(&message));
    let mut again = Vec::new();
    send(&mut again, &message).unwrap();
    assert_eq!(recv::<T>(&mut Cursor::new(&again)).unwrap(), message);
}

fuzz_target!(|data: &[u8]| {
    // As it comes.
    let _ = recv::<Request>(&mut Cursor::new(data));
    // With a valid header, to get to the message.
    let mut frame = (data.len() as u32 + 2).to_le_bytes().to_vec();
    frame.extend(PROTOCOL_VERSION.to_le_bytes());
    frame.extend(data);
    check::<Request>(&frame, Request::redacted);
    check::<Response>(&frame, Response::redacted);
});
