//! Frames the system puts in the TAP adapter, and packets that go back into it.
#![no_main]

use std::sync::Mutex;

use libfuzzer_sys::fuzz_target;
use oxiwg_l2::{EthernetDevice, FrameDevice, Mac, ethernet_link};
use oxiwg_platform::{Device, Result};

#[derive(Default)]
struct Adapter {
    frame: Vec<u8>,
    written: Mutex<Vec<Vec<u8>>>,
}

impl FrameDevice for &Adapter {
    fn read_frame(&self, buf: &mut [u8]) -> Result<usize> {
        let n = self.frame.len().min(buf.len());
        buf[..n].copy_from_slice(&self.frame[..n]);
        Ok(n)
    }
    fn write_frame(&self, frame: &[u8]) -> Result<()> {
        self.written.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    fn mac(&self) -> Mac {
        [0, 0xff, 1, 2, 3, 4]
    }
    fn mtu(&self) -> u16 {
        1420
    }
}

fuzz_target!(|data: &[u8]| {
    let adapter = Adapter {
        frame: data.to_vec(),
        ..Adapter::default()
    };
    let addresses = ["10.0.0.2/24".parse().unwrap(), "fd00::2/64".parse().unwrap()];
    let device = EthernetDevice::new(&adapter, &ethernet_link(&addresses));
    let mut buf = [0; 1500];
    let n = device.read_packet(&mut buf).unwrap();
    if n > 0 {
        assert_eq!(buf[..n], data[14..14 + n]);
    }
    for reply in adapter.written.lock().unwrap().drain(..) {
        assert!(reply.len() >= 14);
    }
    device.write_packet(data).unwrap();
});
