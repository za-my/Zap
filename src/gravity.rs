use gpui::{Bounds, canvas, fill, point, prelude::*, px, rgba, size};
use std::time::Instant;

fn repulsion(distance: f32) -> f32 {
    (1. - distance / 175.).max(0.).powi(2)
}

pub fn layer(tint: u32, since: Option<Instant>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, window, _| {
            let p = window.mouse_position();
            let inside = b.contains(&p);
            let wave = since
                .map(|t| t.elapsed().as_secs_f32() / 1.15)
                .unwrap_or(1.);
            if wave < 1. {
                window.request_animation_frame();
            }
            let w = f32::from(b.size.width);
            let h = f32::from(b.size.height);
            let mx = f32::from(p.x - b.origin.x);
            let my = f32::from(p.y - b.origin.y);
            let pitch = 14.0_f32.max((w * h / 3800.).sqrt());
            for j in 0..(h / pitch) as usize {
                for i in 0..(w / pitch) as usize {
                    let x = (i as f32 + 0.5) * pitch;
                    let y = (j as f32 + 0.5) * pitch;
                    let dx = x - mx;
                    let dy = y - my;
                    let push = if inside { repulsion(dx.hypot(dy)) } else { 0. };
                    let x = x + dx * push;
                    let y = y + dy * push;
                    let ring = if wave < 1. {
                        let r = (x - w * 0.5).hypot(y - h * 0.55);
                        (1. - (r - wave * w.hypot(h) * 0.8).abs() / 38.).max(0.) * (1. - wave)
                    } else {
                        0.
                    };
                    let edge = x.min(w - x).min(y).min(h - y);
                    if edge < 2. {
                        continue;
                    }
                    let alpha = (edge / 52.).min(1.) * (0.21 + 0.45 * push + 0.4 * ring);
                    let d = px(1.65 + push + ring);
                    let pos = b.origin + point(px(x), px(y));
                    window.paint_quad(fill(
                        Bounds::new(pos, size(d, d)),
                        rgba((tint << 8) | (255. * alpha) as u32),
                    ));
                }
            }
        },
    )
    .absolute()
    .inset_0()
}

#[test]
fn repulsion_is_local_and_preserves_radial_order() {
    assert_eq!(repulsion(175.), 0.);
    assert_eq!(repulsion(250.), 0.);
    let mut previous = 0.;
    for i in 1..175 {
        let r = i as f32;
        let displaced = r * (1. + repulsion(r));
        assert!(displaced > r && displaced > previous);
        previous = displaced;
    }
}
