use std::fmt::Write as _;

use qrcodegen::{QrCode, QrCodeEcc};

/// White border the standard asks for, in modules.
const BORDER: i32 = 4;

/// QR code as an SVG image.
pub fn svg(text: &str) -> Option<String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Low).ok()?;
    let size = qr.size() + 2 * BORDER;
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" width=\"{0}\" height=\"{0}\" \
         shape-rendering=\"crispEdges\"><path fill=\"#fff\" d=\"M0 0h{size}v{size}H0z\"/><path d=\"",
        size * 10
    );
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                let _ = write!(out, "M{} {}h1v1h-1z", x + BORDER, y + BORDER);
            }
        }
    }
    out.push_str("\"/></svg>");
    Some(out)
}
