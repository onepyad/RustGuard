use windows_sys::{Win32::Graphics::Gdi::*, core::w};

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

fn indicator(dc: HDC, x: i32, y: i32, scale: f32, on: bool) {
    let r = 5.7 * scale;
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
            let color = if on {
                let g = (234.0 - 82.0 * d + 20.0 * dy) as u32;
                let rb = (218.0 * shine + 45.0 * dy.max(0.0)) as u32;
                rb | (g << 8) | (rb << 16)
            } else {
                ((204.0 - 36.0 * d + 51.0 * shine - 15.0 * dy) as u32) * 0x010101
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
    connected: bool,
    selected: Option<usize>,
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
        let font = |weight| {
            CreateFontW(
                -px(14),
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
        let bold = font(FW_BOLD as i32);
        let normal = font(FW_NORMAL as i32);
        let brush = GetStockObject(DC_BRUSH);
        let fill = |left, top, right, bottom, color| {
            SetDCBrushColor(dc, color);
            FillRect(
                dc,
                &windows_sys::Win32::Foundation::RECT {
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
        text(dc, x + px(9), y + px(3), 0, "Monitoring");
        fill(x + px(9), y + px(26), x + width, y + px(26) + 1, 0x999999);
        SelectObject(dc, normal);
        for (index, label) in LABELS.iter().enumerate() {
            let center = 50 + 26 * index as i32;
            if selected == Some(index) {
                fill(
                    x + px(9),
                    y + px(center - 13),
                    x + width,
                    y + px(center + 13),
                    0xffefdc,
                );
            }
            let top = y + px(center - 8);
            text(dc, x + px(19), top, 0, &format!("{label}:"));
            let on = connected && enabled[index];
            indicator(dc, x + px(154), y + px(center), scale, on);
            let status = if !connected {
                "Unknown"
            } else if errors[index] {
                "Error"
            } else if on {
                "Enabled"
            } else {
                "Disabled"
            };
            text(
                dc,
                x + px(164),
                top,
                if errors[index] { 0x2222bc } else { 0xff8000 },
                status,
            );
        }
        RestoreDC(dc, saved);
        DeleteObject(normal);
        DeleteObject(bold);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn scaled_rows() {
        for s in [1.0, 1.25, 1.5, 2.0] {
            assert_eq!(super::hit((26.0 * s) as i32, s), None);
            for i in 0..13 {
                assert_eq!(super::hit(((50 + i * 26) as f32 * s) as i32, s), Some(i));
            }
            assert_eq!(super::hit((380.0 * s) as i32, s), None);
        }
    }
}
