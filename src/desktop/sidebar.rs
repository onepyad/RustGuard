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

pub const TILE_LABELS: [&str; 13] = [
    "RDP",
    "FTP",
    "HTTP",
    "IMAP",
    "POP3",
    "SMTP",
    "MySQL",
    "MS-SQL",
    "SIP",
    "OpenSSH",
    "Web Forms",
    "RD-WEB",
    "MS-VPN",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedState {
    Green,
    Red,
    Amber,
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

/// Computes the 2-row horizontal tile rectangles for all 13 monitored protocols
/// (9 tiles on row 1, 4 tiles on row 2), matching the RdpGuard Dashboard layout.
pub fn tile_rects(x: i32, y: i32, width: i32, scale: f32) -> [RECT; 13] {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    let gap = px(6);
    let tile_h = px(28);
    let row1_top = y + px(24);
    let row2_top = row1_top + tile_h + px(6);

    let avail = width.max(px(400));
    let r1_count = 9i32;
    let r1_w = ((avail - gap * (r1_count - 1)) / r1_count).max(px(64));

    let r2_w = px(136).min(((avail - gap * 3) / 4).max(px(90)));

    let mut rects = [RECT::default(); 13];
    for (i, slot) in rects.iter_mut().enumerate().take(9) {
        let left = x + i as i32 * (r1_w + gap);
        let right = if i == 8 { x + avail } else { left + r1_w };
        *slot = RECT {
            left,
            top: row1_top,
            right,
            bottom: row1_top + tile_h,
        };
    }
    for (j, slot) in rects.iter_mut().enumerate().skip(9) {
        let col = (j - 9) as i32;
        let left = x + col * (r2_w + gap);
        *slot = RECT {
            left,
            top: row2_top,
            right: left + r2_w,
            bottom: row2_top + tile_h,
        };
    }
    rects
}

pub fn hit_grid(mx: i32, my: i32, x: i32, y: i32, width: i32, scale: f32) -> Option<usize> {
    let rects = tile_rects(x, y, width, scale);
    rects
        .iter()
        .position(|r| mx >= r.left && mx < r.right && my >= r.top && my < r.bottom)
}

fn text(dc: HDC, x: i32, y: i32, color: u32, value: &str) {
    let buf: Vec<_> = value.encode_utf16().collect();
    // SAFETY: the UTF-16 slice stays alive throughout the synchronous draw.
    unsafe {
        SetTextColor(dc, color);
        TextOutW(dc, x, y, buf.as_ptr(), buf.len() as i32);
    }
}

fn indicator(dc: HDC, x: i32, y: i32, radius: f32, state: LedState) {
    let half = radius.ceil() as i32;
    for j in -half..=half {
        for i in -half..=half {
            let dx = (i as f32 + 0.5) / radius;
            let dy = (j as f32 + 0.5) / radius;
            let d = dx * dx + dy * dy;
            if d > 1.0 {
                continue;
            }
            let shine = (1.0 - dx * dx * 1.6 - (dy + 0.42).powi(2) * 7.0).max(0.0);
            // GDI COLORREF layout is 0x00BBGGRR.
            let color = match state {
                LedState::Green => {
                    let g = (218.0 - 65.0 * d + 16.0 * dy).clamp(0.0, 255.0) as u32;
                    let r = (34.0 + 185.0 * shine).clamp(0.0, 255.0) as u32;
                    let b = (78.0 + 145.0 * shine).clamp(0.0, 255.0) as u32;
                    r | (g << 8) | (b << 16)
                }
                LedState::Red => {
                    let r = (232.0 - 68.0 * d + 16.0 * dy).clamp(0.0, 255.0) as u32;
                    let gb = (48.0 + 175.0 * shine).clamp(0.0, 255.0) as u32;
                    r | (gb << 8) | (gb << 16)
                }
                LedState::Amber => {
                    let r = (242.0 - 45.0 * d).clamp(0.0, 255.0) as u32;
                    let g = (158.0 - 45.0 * d + 75.0 * shine).clamp(0.0, 255.0) as u32;
                    let b = (22.0 + 165.0 * shine).clamp(0.0, 255.0) as u32;
                    r | (g << 8) | (b << 16)
                }
                LedState::Gray => {
                    let v =
                        (182.0 - 34.0 * d + 52.0 * shine - 12.0 * dy).clamp(0.0, 255.0) as u32;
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

/// Draws the top RdpGuard-style service & protection status header bar.
#[allow(clippy::too_many_arguments)]
pub fn draw_header(
    dc: HDC,
    width: i32,
    scale: f32,
    connected: bool,
    mode: Option<&str>,
    debug: bool,
    fw_disabled: bool,
    subtitle: &str,
) {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        let header_h = px(54);
        SetBkMode(dc, TRANSPARENT as i32);
        let brush = GetStockObject(DC_BRUSH);
        SetDCBrushColor(dc, 0xffffff);
        FillRect(
            dc,
            &RECT {
                left: 0,
                top: 0,
                right: width,
                bottom: header_h,
            },
            brush,
        );
        // Subtle 1px bottom border (#D8DFE8 -> BGR 0xE8DFD8)
        SetDCBrushColor(dc, 0xe8dfd8);
        FillRect(
            dc,
            &RECT {
                left: 0,
                top: header_h - 1,
                right: width,
                bottom: header_h,
            },
            brush,
        );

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
                w!("Segoe UI"),
            )
        };
        let title_font = make_font(15, FW_SEMIBOLD as i32);
        let sub_font = make_font(12, FW_NORMAL as i32);
        let badge_font = make_font(13, FW_SEMIBOLD as i32);

        let dot_state = if !connected {
            LedState::Red
        } else {
            match mode {
                Some("enforce") => LedState::Green,
                Some("observe") => LedState::Amber,
                _ => LedState::Red,
            }
        };
        indicator(dc, px(24), px(27), 6.5 * scale, dot_state);

        SelectObject(dc, title_font);
        text(dc, px(42), px(9), 0x2a1f16, "Служба GuardObserver");

        SelectObject(dc, sub_font);
        text(dc, px(42), px(29), 0x7a6b5d, subtitle);

        // Protection status label to the left of the header buttons
        let (prot_label, prot_color) = if !connected {
            ("Отключена", 0x2626b8)
        } else if fw_disabled {
            ("Firewall выкл.!", 0x1c1cd8)
        } else {
            match mode {
                Some("enforce") => ("Включена", 0x3d8015),
                Some("observe") => ("Наблюдение", 0x0953b4),
                Some("cleanup") => ("Очистка", 0x2626b8),
                _ => ("Неизвестно", 0x777777),
            }
        };
        let status_x = if fw_disabled {
            (width - px(710)).max(px(230))
        } else {
            (width - px(570)).max(px(260))
        };
        if width >= px(760) {
            SelectObject(dc, sub_font);
            text(dc, status_x, px(19), 0x7a6b5d, "Защита:");
            SelectObject(dc, badge_font);
            text(dc, status_x + px(54), px(18), prot_color, prot_label);
            if debug && !fw_disabled {
                let dbg_x = status_x + px(142);
                SetDCBrushColor(dc, 0xd8effe);
                FillRect(
                    dc,
                    &RECT {
                        left: dbg_x,
                        top: px(17),
                        right: dbg_x + px(54),
                        bottom: px(35),
                    },
                    brush,
                );
                SelectObject(dc, sub_font);
                text(dc, dbg_x + px(7), px(18), 0x0953b4, "DEBUG");
            }
        }

        RestoreDC(dc, saved);
        DeleteObject(badge_font);
        DeleteObject(sub_font);
        DeleteObject(title_font);
    }
}

/// Draws the 2-row "Отслеживаемые протоколы" tile grid matching RdpGuard Dashboard.
#[allow(clippy::too_many_arguments)]
pub fn draw_protocols(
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
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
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
                w!("Segoe UI"),
            )
        };
        let heading_font = make_font(13, FW_SEMIBOLD as i32);
        let tile_font = make_font(12, FW_NORMAL as i32);
        let tile_bold = make_font(12, FW_SEMIBOLD as i32);
        let hint_font = make_font(11, FW_NORMAL as i32);
        let badge_font = make_font(10, FW_BOLD as i32);

        SelectObject(dc, heading_font);
        text(dc, x, y + px(2), 0x2a1f16, "Отслеживаемые протоколы");

        SelectObject(dc, hint_font);
        let hint = "Нажмите на протокол для настройки";
        let hint_w: Vec<u16> = hint.encode_utf16().collect();
        let mut hsz = SIZE::default();
        GetTextExtentPoint32W(dc, hint_w.as_ptr(), hint_w.len() as i32, &mut hsz);
        if width > hsz.cx + px(220) {
            text(dc, x + width - hsz.cx, y + px(4), 0x8a7d70, hint);
        }

        let rects = tile_rects(x, y, width, scale);
        let brush = GetStockObject(DC_BRUSH);
        let pen = GetStockObject(DC_PEN);
        SelectObject(dc, brush);
        SelectObject(dc, pen);

        for (index, r) in rects.iter().enumerate() {
            let state = led_state(connected, enabled[index], errors[index]);
            let is_hover = hovered == Some(index);
            let is_sel = selected == Some(index);

            // COLORREF is 0x00BBGGRR
            let (bg, border) = if is_sel {
                (0xffede0, 0xd87025)
            } else if is_hover {
                (0xfff5ec, 0xeb8438)
            } else {
                match state {
                    LedState::Green => (0xf4fdf0, 0xa8e090),
                    LedState::Red => (0xf2f2fe, 0x9898eb),
                    _ => (0xffffff, 0xd8d0c8),
                }
            };
            SetDCBrushColor(dc, bg);
            SetDCPenColor(dc, border);
            RoundRect(dc, r.left, r.top, r.right, r.bottom, px(6), px(6));

            let cy = (r.top + r.bottom) / 2;
            indicator(dc, r.left + px(11), cy, 4.0 * scale, state);

            SelectObject(
                dc,
                if state == LedState::Green || is_hover {
                    tile_bold
                } else {
                    tile_font
                },
            );
            let label_color = match state {
                LedState::Green => 0x203b14,
                LedState::Red => 0x1e1ea8,
                _ => 0x3b332c,
            };
            let label = TILE_LABELS[index];
            let lbuf: Vec<u16> = label.encode_utf16().collect();
            let mut lsz = SIZE::default();
            GetTextExtentPoint32W(dc, lbuf.as_ptr(), lbuf.len() as i32, &mut lsz);
            text(dc, r.left + px(20), cy - lsz.cy / 2, label_color, label);

            if connected
                && let Some((badge, is_alert)) = format_badge(counts[index].0, counts[index].1)
            {
                SelectObject(dc, badge_font);
                let bbuf: Vec<u16> = badge.encode_utf16().collect();
                let mut bsz = SIZE::default();
                GetTextExtentPoint32W(dc, bbuf.as_ptr(), bbuf.len() as i32, &mut bsz);
                let pill_w = bsz.cx + px(8);
                let pill_right = r.right - px(4);
                let pill_left = pill_right - pill_w;
                if pill_left >= r.left + px(22) + lsz.cx {
                    let pill_top = cy - px(7);
                    let pill_bottom = cy + px(7);
                    SetDCBrushColor(dc, if is_alert { 0x3842dc } else { 0xece6df });
                    SetDCPenColor(dc, if is_alert { 0x3842dc } else { 0xece6df });
                    RoundRect(dc, pill_left, pill_top, pill_right, pill_bottom, px(5), px(5));
                    SetTextColor(dc, if is_alert { 0xffffff } else { 0x55483c });
                    TextOutW(
                        dc,
                        pill_left + (pill_w - bsz.cx) / 2,
                        pill_top + ((pill_bottom - pill_top) - bsz.cy) / 2,
                        bbuf.as_ptr(),
                        bbuf.len() as i32,
                    );
                }
            }
        }

        // Subtle divider line below protocol grid
        let div_y = y + px(92);
        SetDCBrushColor(dc, 0xe4dcd4);
        FillRect(
            dc,
            &RECT {
                left: x,
                top: div_y,
                right: x + width,
                bottom: div_y + 1,
            },
            brush,
        );

        RestoreDC(dc, saved);
        DeleteObject(badge_font);
        DeleteObject(hint_font);
        DeleteObject(tile_bold);
        DeleteObject(tile_font);
        DeleteObject(heading_font);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaled_rows() {
        for s in [1.0f32, 1.25, 1.5, 2.0] {
            let x = (14.0 * s).round() as i32;
            let y = (64.0 * s).round() as i32;
            let w = (1000.0 * s).round() as i32;
            let rects = tile_rects(x, y, w, s);
            assert_eq!(hit_grid(x, y, x, y, w, s), None);
            for (i, r) in rects.iter().enumerate() {
                let cx = (r.left + r.right) / 2;
                let cy = (r.top + r.bottom) / 2;
                assert_eq!(hit_grid(cx, cy, x, y, w, s), Some(i));
            }
            assert_eq!(hit_grid(x, y + (120.0 * s) as i32, x, y, w, s), None);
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
