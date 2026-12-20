use windows_sys::{
    Win32::{
        Foundation::{RECT, SIZE},
        Graphics::Gdi::*,
    },
    core::w,
};

pub const LABELS: [&str; 14] = [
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
    "SMB",
];

pub const TILE_LABELS: [&str; 14] = [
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
    "SMB",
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

/// Computes the 2-row horizontal tile rectangles for all 14 monitored protocols
/// (7 tiles on row 1, 7 tiles on row 2), matching the RdpGuard Dashboard layout.
pub fn tile_rects(x: i32, y: i32, width: i32, scale: f32) -> [RECT; 14] {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    let gap = px(8);
    let tile_h = px(34);
    let row1_top = y + px(32);
    let row2_top = row1_top + tile_h + gap;

    let avail = width.clamp(px(690), px(985));
    let available = avail - gap * 6;
    let row1_weights = [0, 14, 28, 42, 56, 70, 84, 100];
    let row2_weights = [0, 15, 27, 42, 60, 74, 88, 100];

    let mut rects = [RECT::default(); 14];
    for (i, slot) in rects.iter_mut().enumerate().take(7) {
        let left = x + i as i32 * gap + available * row1_weights[i] / 100;
        let right = x + i as i32 * gap + available * row1_weights[i + 1] / 100;
        *slot = RECT {
            left,
            top: row1_top,
            right,
            bottom: row1_top + tile_h,
        };
    }
    for (j, slot) in rects.iter_mut().enumerate().skip(7) {
        let col = j - 7;
        let left = x + col as i32 * gap + available * row2_weights[col] / 100;
        let right = x + col as i32 * gap + available * row2_weights[col + 1] / 100;
        *slot = RECT {
            left,
            top: row2_top,
            right,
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
    let r = radius.round() as i32;
    let color = match state {
        LedState::Green => 0x37862b,
        LedState::Red => 0x3030b8,
        LedState::Gray => 0x86817b,
    };
    unsafe {
        let old_pen = SelectObject(dc, GetStockObject(NULL_PEN));
        let old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
        SetDCBrushColor(dc, color);
        Ellipse(dc, x - r, y - r, x + r + 1, y + r + 1);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
    }
}

fn font(size: i32, weight: u32) -> HFONT {
    unsafe {
        CreateFontW(
            -size,
            0,
            0,
            0,
            weight as i32,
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
    }
}

fn divider(dc: HDC, x: i32, right: i32, y: i32) {
    unsafe {
        SetDCBrushColor(dc, 0xdcd6d1);
        FillRect(
            dc,
            &RECT {
                left: x,
                right,
                top: y,
                bottom: y + 1,
            },
            GetStockObject(DC_BRUSH),
        );
    }
}

pub fn draw_header(
    dc: HDC,
    width: i32,
    scale: f32,
    connected: bool,
    subtitle: &str,
    warning: bool,
    section: &str,
) {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        FillRect(
            dc,
            &RECT {
                left: 0,
                top: 0,
                right: width,
                bottom: px(258),
            },
            GetStockObject(WHITE_BRUSH),
        );
        SetBkMode(dc, TRANSPARENT as i32);
        let heading = font(px(17), FW_SEMIBOLD);
        let regular = font(px(14), FW_NORMAL);
        indicator(
            dc,
            px(28),
            px(36),
            7. * scale,
            if connected {
                LedState::Green
            } else {
                LedState::Red
            },
        );
        SelectObject(dc, heading);
        text(dc, px(47), px(14), 0x29221c, "Служба GuardObserver");
        text(dc, px(22), px(226), 0x29221c, section);
        SelectObject(dc, regular);
        text(
            dc,
            px(47),
            px(37),
            if warning { 0x2929a6 } else { 0x695f57 },
            subtitle,
        );
        if connected {
            text(dc, width - px(299), px(26), 0x695f57, "Режим защиты");
        }
        divider(dc, px(22), width - px(22), px(72));
        RestoreDC(dc, saved);
        DeleteObject(heading);
        DeleteObject(regular);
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
    enabled: &[bool; 14],
    errors: &[bool; 14],
    counts: &[(u64, u64); 14],
    connected: bool,
    hovered: Option<usize>,
) {
    let px = |n: i32| (n as f32 * scale).round() as i32;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 {
            return;
        }
        SetBkMode(dc, TRANSPARENT as i32);

        let heading_font = font(px(17), FW_SEMIBOLD);
        let tile_font = font(px(14), FW_NORMAL);
        let hint_font = font(px(13), FW_NORMAL);
        SelectObject(dc, heading_font);
        text(dc, x, y, 0x29221c, "Протоколы");
        SelectObject(dc, hint_font);
        let hint = if !connected {
            "Для настройки нужна связь со службой".to_owned()
        } else if let Some(i) = hovered {
            let state = match led_state(true, enabled[i], errors[i]) {
                LedState::Green => "работает",
                LedState::Red => "ошибка",
                LedState::Gray => "отключён",
            };
            format!(
                "{} · {}     События: {}     Срабатывания: {}",
                LABELS[i], state, counts[i].0, counts[i].1
            )
        } else {
            "Выберите протокол, чтобы настроить защиту".to_owned()
        };
        let mut area = RECT {
            left: x + px(145),
            top: y + px(2),
            right: x + width,
            bottom: y + px(23),
        };
        let mut buf: Vec<_> = hint.encode_utf16().collect();
        SetTextColor(dc, 0x695f57);
        DrawTextW(
            dc,
            buf.as_mut_ptr(),
            buf.len() as i32,
            &mut area,
            DT_RIGHT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );

        let rects = tile_rects(x, y, width, scale);
        let brush = GetStockObject(DC_BRUSH);
        let pen = GetStockObject(DC_PEN);
        SelectObject(dc, brush);
        SelectObject(dc, pen);

        for (index, r) in rects.iter().enumerate() {
            let state = led_state(connected, enabled[index], errors[index]);
            let is_hover = hovered == Some(index);
            SetDCBrushColor(dc, if is_hover { 0xfff5ec } else { 0xffffff });
            SetDCPenColor(dc, if is_hover { 0xbc7023 } else { 0xcac4bd });
            Rectangle(dc, r.left, r.top, r.right, r.bottom);
            let cy = (r.top + r.bottom) / 2;
            SelectObject(dc, tile_font);
            let label = TILE_LABELS[index];
            let lbuf: Vec<u16> = label.encode_utf16().collect();
            let mut lsz = SIZE::default();
            GetTextExtentPoint32W(dc, lbuf.as_ptr(), lbuf.len() as i32, &mut lsz);
            let start = ((r.left + r.right - lsz.cx - px(17)) / 2).max(r.left + px(4));
            indicator(dc, start + px(4), cy, 4.0 * scale, state);
            text(dc, start + px(17), cy - lsz.cy / 2, 0x332b24, label);
        }
        divider(dc, x, x + width, y + px(121));
        RestoreDC(dc, saved);
        DeleteObject(hint_font);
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
}
