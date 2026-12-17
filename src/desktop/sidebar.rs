use windows_sys::{
    Win32::{
        Foundation::{RECT, SIZE},
        Graphics::Gdi::*,
    },
    core::w,
};

pub const LABELS: [&str; 13] = [
    "RDP",
    "FTP",
    "HTTP",
    "IMAP",
    "POP3",
    "SMTP",
    "MySQL",
    "MS-SQL",
    "VoIP/SIP",
    "OpenSSH",
    "Web Forms",
    "RD Web Access",
    "MS VPN (RRAS)",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedState {
    Green,
    Red,
    Gray,
}

pub fn led_state(connected: bool, enabled: bool, has_error: bool) -> LedState {
    if !connected {
        LedState::Gray
    } else if has_error {
        LedState::Red
    } else if enabled {
        LedState::Green
    } else {
        LedState::Gray
    }
}

pub fn compact_count(n: u64) -> String {
    if n < 1_000 {
        n.to_string()
    } else if n < 10_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else if n < 1_000_000 {
        format!("{}k", n / 1_000)
    } else {
        format!("{}M", n / 1_000_000)
    }
}

/// Returns `(badge_text, is_block_alert)` when a protocol has telemetry activity.
pub fn format_badge(events_seen: u64, blocks_triggered: u64) -> Option<(String, bool)> {
    if blocks_triggered > 0 {
        Some((compact_count(blocks_triggered), true))
    } else if events_seen > 0 {
        Some((compact_count(events_seen), false))
    } else {
        None
    }
}

pub fn hit(y_relative: i32, scale: f32) -> Option<usize> {
    let row = ((y_relative as f32 / scale - 37.0) / 26.0).floor();
    (0.0..LABELS.len() as f32)
        .contains(&row)
        .then_some(row as usize)
}

fn text(dc: HDC, x: i32, y: i32, color: u32, value: &str) {
    let buf: Vec<_> = value.encode_utf16().collect();
    // SAFETY: the UTF-16 slice stays alive throughout the synchronous draw.
    unsafe {
        SetTextColor(dc, color);
        TextOutW(dc, x, y, buf.as_ptr(), buf.len() as i32);
    }
}

fn indicator(dc: HDC, x: i32, y: i32, scale: f32, state: LedState) {
    let r = 5.5 * scale;
    let half = r.ceil() as i32;
    for j in -half..half {
        for i in -half..half {
            let dx = (i as f32 + 0.5) / r;
            let dy = (j as f32 + 0.5) / r;
            let d = dx * dx + dy * dy;
            if d > 1.0 {
                continue;
            }
            let shine = (1.0 - dx * dx * 1.6 - (dy + 0.42).powi(2) * 7.0).max(0.0);
            // GDI COLORREF layout is 0x00BBGGRR.
            let color = match state {
                LedState::Green => {
                    let g = (234.0 - 82.0 * d + 20.0 * dy).clamp(0.0, 255.0) as u32;
                    let rb = (218.0 * shine + 45.0 * dy.max(0.0)).clamp(0.0, 255.0) as u32;
                    rb | (g << 8) | (rb << 16)
                }
                LedState::Red => {
                    let red = (236.0 - 84.0 * d + 18.0 * dy).clamp(0.0, 255.0) as u32;
                    let gb = (214.0 * shine + 34.0 * dy.max(0.0)).clamp(0.0, 255.0) as u32;
                    red | (gb << 8) | (gb << 16)
                }
                LedState::Gray => {
                    let v =
                        (204.0 - 36.0 * d + 51.0 * shine - 15.0 * dy).clamp(0.0, 255.0) as u32;
                    v * 0x010101
                }
            };
            // SAFETY: drawing only within the clipped paint context.
            unsafe {
                SetPixelV(dc, x + i, y + j, color);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn draw(
    dc: HDC,
    x: i32,
    y: i32,
    width: i32,
    scale: f32,
    enabled: &[bool; 13],
    errors: &[bool; 13],
    counts: &[(u64, u64); 13],
    connected: bool,
    selected: Option<usize>,
    hovered: Option<usize>,
) {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    // SAFETY: the caller supplies the paint DC. SaveDC isolates clipping,
    // colors and font selection. Restore the original font before deletion.
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        IntersectClipRect(dc, x, y, x + width, y + px(390));
        SetBkMode(dc, TRANSPARENT as i32);
        let make_font = |size: i32, weight: i32| {
            CreateFontW(
                -px(size),
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET.into(),
                0,
                0,
                CLEARTYPE_QUALITY.into(),
                0,
                w!("Tahoma"),
            )
        };
        let bold = make_font(14, FW_BOLD as i32);
        let normal = make_font(13, FW_NORMAL as i32);
        let badge_font = make_font(11, FW_BOLD as i32);
        let brush = GetStockObject(DC_BRUSH);
        let fill = |left, top, right, bottom, color| {
            SetDCBrushColor(dc, color);
            FillRect(
                dc,
                &RECT {
                    left,
                    top,
                    right,
                    bottom,
                },
                brush,
            );
        };
        fill(x, y, x + width, y + px(390), 0xffffff);
        SelectObject(dc, bold);
        text(dc, x + px(9), y + px(3), 0x1a1a1a, "Monitoring");
        fill(x + px(9), y + px(26), x + width - px(4), y + px(26) + 1, 0xb0b0b0);
        for (index, label) in LABELS.iter().enumerate() {
            SelectObject(dc, normal);
            let center = 50 + 26 * index as i32;
            if selected == Some(index) {
                fill(
                    x + px(4),
                    y + px(center - 13),
                    x + width - px(2),
                    y + px(center + 13),
                    0xffefdc,
                );
            } else if hovered == Some(index) {
                fill(
                    x + px(4),
                    y + px(center - 13),
                    x + width - px(2),
                    y + px(center + 13),
                    0xfaf3eb,
                );
            }
            let top = y + px(center - 8);
            text(dc, x + px(12), top, 0x111111, &format!("{label}:"));
            let state = led_state(connected, enabled[index], errors[index]);
            indicator(dc, x + px(129), y + px(center), scale, state);
            let (status, status_color) = match state {
                LedState::Red => ("Error", 0x2222bc),
                LedState::Green => ("Enabled", 0xd46a00),
                LedState::Gray if !connected => ("Unknown", 0x777777),
                LedState::Gray => ("Disabled", 0x808080),
            };
            text(dc, x + px(139), top, status_color, status);

            if connected && let Some((badge, is_alert)) = format_badge(counts[index].0, counts[index].1) {
                SelectObject(dc, badge_font);
                let buf: Vec<u16> = badge.encode_utf16().collect();
                let mut sz = SIZE::default();
                GetTextExtentPoint32W(dc, buf.as_ptr(), buf.len() as i32, &mut sz);
                let pill_w = sz.cx + px(8);
                let right = x + width - px(5);
                let left = right - pill_w;
                if left >= x + px(190) {
                    let pill_top = y + px(center - 8);
                    let pill_bottom = y + px(center + 8);
                    fill(
                        left,
                        pill_top,
                        right,
                        pill_bottom,
                        if is_alert { 0x3543d6 } else { 0xede6de },
                    );
                    SetTextColor(dc, if is_alert { 0xffffff } else { 0x554433 });
                    let tx = left + (pill_w - sz.cx) / 2;
                    let ty = pill_top + ((pill_bottom - pill_top) - sz.cy) / 2;
                    TextOutW(dc, tx, ty, buf.as_ptr(), buf.len() as i32);
                }
            }
        }
        RestoreDC(dc, saved);
        DeleteObject(badge_font);
        DeleteObject(normal);
        DeleteObject(bold);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaled_rows() {
        for s in [1.0, 1.25, 1.5, 2.0] {
            assert_eq!(hit((26.0 * s) as i32, s), None);
            for i in 0..13 {
                assert_eq!(hit(((50 + i * 26) as f32 * s) as i32, s), Some(i));
            }
            assert_eq!(hit((380.0 * s) as i32, s), None);
        }
    }

    #[test]
    fn led_states_prioritize_disconnect_and_error() {
        assert_eq!(led_state(false, true, true), LedState::Gray);
        assert_eq!(led_state(true, true, true), LedState::Red);
        assert_eq!(led_state(true, false, true), LedState::Red);
        assert_eq!(led_state(true, true, false), LedState::Green);
        assert_eq!(led_state(true, false, false), LedState::Gray);
    }

    #[test]
    fn badge_formatting_is_compact() {
        assert_eq!(format_badge(0, 0), None);
        assert_eq!(format_badge(42, 0), Some(("42".into(), false)));
        assert_eq!(format_badge(1500, 0), Some(("1.5k".into(), false)));
        assert_eq!(format_badge(500, 3), Some(("3".into(), true)));
        assert_eq!(format_badge(500, 12_500), Some(("12k".into(), true)));
    }
}
