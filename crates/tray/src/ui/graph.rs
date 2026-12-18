//! Live download/upload speed graph, drawn with `canvas`: two smoothed areas with a vertical
//! gradient fill, a glowing line on top and a faint grid.

use std::collections::VecDeque;

use iced::widget::canvas::{self, Geometry, Path, Stroke, Text, gradient};
use iced::{Color, Point, Rectangle, Renderer, Theme, mouse};

use super::theme::{self, alpha};

/// Samples kept: with a sample every 2 s, the last three minutes.
pub const CAPACITY: usize = 90;

/// Bytes per second, oldest first.
#[derive(Debug, Default, Clone)]
pub struct Speeds {
    pub rx: VecDeque<f32>,
    pub tx: VecDeque<f32>,
}

impl Speeds {
    pub fn push(&mut self, rx: f32, tx: f32) {
        for (q, v) in [(&mut self.rx, rx), (&mut self.tx, tx)] {
            if q.len() == CAPACITY {
                q.pop_front();
            }
            q.push_back(v.max(0.0));
        }
    }

    pub fn last(&self) -> (f32, f32) {
        (
            self.rx.back().copied().unwrap_or(0.0),
            self.tx.back().copied().unwrap_or(0.0),
        )
    }
}

pub fn rate(bytes_per_sec: f32) -> String {
    let b = f64::from(bytes_per_sec);
    if b >= 1e6 {
        format!("{:.1} MB/s", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} KB/s", b / 1e3)
    } else {
        format!("{b:.0} B/s")
    }
}

#[derive(Debug)]
pub struct Graph<'a> {
    pub speeds: &'a Speeds,
    /// Kept by the app and cleared on each new sample, so other redraws (animation frames,
    /// mouse moves) reuse the drawing.
    pub cache: &'a canvas::Cache,
}

impl<Message> canvas::Program<Message> for Graph<'_> {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let geometry = self.cache.draw(renderer, bounds.size(), |frame| {
            let (w, h) = (bounds.width, bounds.height);
            let top = 22.0;
            let plot_h = (h - top - 6.0).max(1.0);

            // Grid.
            for i in 0..4 {
                let y = top + plot_h * i as f32 / 3.0;
                frame.stroke(
                    &Path::line(Point::new(0.0, y), Point::new(w, y)),
                    Stroke::default()
                        .with_color(alpha(Color::WHITE, 0.05))
                        .with_width(1.0),
                );
            }

            let peak = self
                .speeds
                .rx
                .iter()
                .chain(&self.speeds.tx)
                .copied()
                .fold(0.0_f32, f32::max);
            // Headroom, and a floor so an idle tunnel is a flat line rather than noise.
            let scale = (peak * 1.15).max(2048.0);

            frame.fill_text(Text {
                content: rate(peak),
                position: Point::new(w - 4.0, 2.0),
                color: theme::MUTED,
                size: 12.0.into(),
                font: theme::MONO,
                align_x: iced::alignment::Horizontal::Right.into(),
                ..Text::default()
            });

            for (series, color) in [(&self.speeds.tx, theme::COPPER), (&self.speeds.rx, theme::GREEN)] {
                if series.len() < 2 {
                    continue;
                }
                let step = w / (CAPACITY - 1) as f32;
                let start = (CAPACITY - series.len()) as f32 * step;
                let pts: Vec<Point> = series
                    .iter()
                    .enumerate()
                    .map(|(i, v)| Point::new(start + i as f32 * step, top + plot_h * (1.0 - v / scale)))
                    .collect();

                let line = smooth(&pts, None);
                let area = smooth(&pts, Some(top + plot_h));
                let fill = gradient::Linear::new(Point::new(0.0, top), Point::new(0.0, top + plot_h))
                    .add_stop(0.0, alpha(color, 0.45))
                    .add_stop(1.0, alpha(color, 0.02));
                frame.fill(&area, fill);
                // Glow under the line, then the line.
                frame.stroke(
                    &line,
                    Stroke::default().with_color(alpha(color, 0.25)).with_width(5.0),
                );
                frame.stroke(&line, Stroke::default().with_color(color).with_width(2.0));
                if let Some(p) = pts.last() {
                    frame.fill(&Path::circle(*p, 3.5), color);
                    frame.fill(&Path::circle(*p, 7.0), alpha(color, 0.2));
                }
            }
        });
        vec![geometry]
    }
}

/// Catmull-Rom through the points, as cubic Béziers. With `floor`, closes the shape down to it.
fn smooth(pts: &[Point], floor: Option<f32>) -> Path {
    Path::new(|b| {
        let first = pts[0];
        match floor {
            Some(y) => {
                b.move_to(Point::new(first.x, y));
                b.line_to(first);
            }
            None => b.move_to(first),
        }
        for i in 0..pts.len() - 1 {
            let p0 = pts[i.saturating_sub(1)];
            let (p1, p2) = (pts[i], pts[i + 1]);
            let p3 = pts[(i + 2).min(pts.len() - 1)];
            let c1 = Point::new(p1.x + (p2.x - p0.x) / 6.0, p1.y + (p2.y - p0.y) / 6.0);
            let c2 = Point::new(p2.x - (p3.x - p1.x) / 6.0, p2.y - (p3.y - p1.y) / 6.0);
            b.bezier_curve_to(c1, c2, p2);
        }
        if let Some(y) = floor {
            b.line_to(Point::new(pts[pts.len() - 1].x, y));
            b.close();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_last_samples() {
        let mut s = Speeds::default();
        for i in 0..(CAPACITY + 10) {
            s.push(i as f32, -1.0);
        }
        assert_eq!(s.rx.len(), CAPACITY);
        assert_eq!(s.last(), ((CAPACITY + 9) as f32, 0.0));
    }

    #[test]
    fn rates() {
        assert_eq!(rate(512.0), "512 B/s");
        assert_eq!(rate(1_500.0), "1.5 KB/s");
        assert_eq!(rate(2_500_000.0), "2.5 MB/s");
    }
}
