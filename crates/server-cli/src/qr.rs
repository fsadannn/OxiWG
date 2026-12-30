//! QR codes drawn in the terminal.

use qrcodegen::{QrCode, QrCodeEcc};

/// Light border around the code, in modules.
const BORDER: i32 = 2;

pub struct Qr(QrCode);

impl Qr {
    pub fn new(text: &str) -> Result<Self, String> {
        // Lowest correction: a screen has no stains, and a smaller code fits more terminals.
        QrCode::encode_text(text, QrCodeEcc::Low)
            .map(Self)
            .map_err(|_| "the configuration is too long for a QR code; use --conf".to_owned())
    }

    /// Columns it takes.
    pub fn width(&self) -> usize {
        usize::try_from(self.0.size() + 2 * BORDER).unwrap_or(usize::MAX)
    }

    /// Two modules per character, one above the other. Black on white whatever the terminal's
    /// colors are, since many scanners don't read inverted codes.
    pub fn draw(&self) -> String {
        let size = self.0.size();
        let mut out = String::new();
        for y in (-BORDER..size + BORDER).step_by(2) {
            out.push_str("\x1b[38;5;16;48;5;231m");
            for x in -BORDER..size + BORDER {
                out.push(match (self.0.get_module(x, y), self.0.get_module(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            out.push_str("\x1b[0m\n");
        }
        out
    }
}
