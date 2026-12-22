//! One exchange behind by design: the completed response is reported in the next request.
use serde_json::{Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Sample {
    measured_at: Option<(Instant, u64)>,
    rtt_ms: Option<u64>,
    network_ms: Option<u64>,
    clock_offset_ms: Option<i64>,
}

// Windows wall time can be quantized even when the monotonic timer is precise.
const CLOCK_TOLERANCE_MS: u64 = 100;

impl Sample {
    pub fn measure(start: u64, end: u64, elapsed: Duration, response: &Value) -> Self {
        let rtt = elapsed.as_millis() as u64;
        let mut sample = Self {
            measured_at: Some((Instant::now(), end)),
            rtt_ms: Some(rtt),
            ..Self::default()
        };
        let (Some(rx), Some(tx)) = (
            response["received_ms"].as_u64(),
            response["sent_ms"].as_u64(),
        ) else {
            return sample;
        };
        if start == 0
            || rx == 0
            || tx < rx
            || end < start
            || (end - start).abs_diff(rtt) > CLOCK_TOLERANCE_MS
            || tx - rx > rtt.saturating_add(CLOCK_TOLERANCE_MS)
        {
            return sample;
        }
        // Positive means that the agent is ahead. Keep arithmetic signed and wide
        // until after cancellation of the two epoch-sized timestamps.
        let skew = (i128::from(start) - i128::from(rx) + i128::from(end) - i128::from(tx)) / 2;
        sample.clock_offset_ms = i64::try_from(skew).ok();
        sample.network_ms = Some(rtt.saturating_sub(tx - rx));
        sample
    }
}

#[derive(Default, Clone, Copy)]
pub struct Health {
    sample: Sample,
    successes: u64,
    failures: u64,
    consecutive_failures: u64,
}

impl Health {
    pub fn failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.sample = Sample::default();
    }
    pub fn success(&mut self, sample: Sample) {
        self.successes = self.successes.saturating_add(1);
        self.consecutive_failures = 0;
        self.sample = sample;
    }
    pub fn report(&self, sync_secs: u64) -> Value {
        let now = wall_ms();
        let mut sample = self.sample;
        if let Some((at, wall)) = sample.measured_at
            && now.abs_diff(wall.saturating_add(at.elapsed().as_millis() as u64))
                > CLOCK_TOLERANCE_MS
        {
            sample.clock_offset_ms = None;
        }
        json!({
            "sent_ms":now,
            "rtt_ms":sample.rtt_ms,
            "network_ms":sample.network_ms,
            "clock_offset_ms":sample.clock_offset_ms,
            "successes":self.successes,
            "failures":self.failures,
            "consecutive_failures":self.consecutive_failures,
            "sync_secs":sync_secs
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_offsets_and_processing_delay() {
        for shift in [-610000i64, 0, 35000] {
            let start = (1000000 + shift) as u64;
            let response = json!({"received_ms":1000010,"sent_ms":1000090});
            let sample = Sample::measure(start, start + 100, Duration::from_millis(100), &response);
            assert_eq!(sample.network_ms, Some(20));
            assert_eq!(sample.clock_offset_ms, Some(shift));
        }
    }
    #[test]
    fn clock_steps_and_old_servers_do_not_forge_zero_skew() {
        for (end, resp) in [
            (1100, json!({"server_time":1})),
            (1100, json!({"received_ms":1020,"sent_ms":1000})),
            (1100, json!({"received_ms":1020,"sent_ms":1400})),
            (500, json!({"received_ms":1020,"sent_ms":1080})),
            (3100, json!({"received_ms":1020,"sent_ms":1080})),
        ] {
            let s = Sample::measure(1000, end, Duration::from_millis(100), &resp);
            assert_eq!(s.rtt_ms, Some(100));
            assert!(s.clock_offset_ms.is_none() && s.network_ms.is_none());
        }
    }
    #[test]
    fn failures_are_reported_on_recovery_and_stale_skew_dropped() {
        let mut h = Health::default();
        assert!(h.report(30)["rtt_ms"].is_null());
        let sample = Sample {
            measured_at: None,
            rtt_ms: Some(90),
            network_ms: Some(80),
            clock_offset_ms: Some(-5000),
        };
        h.success(sample);
        h.sample.measured_at = Some((Instant::now(), wall_ms() + 99999));
        assert!(h.report(30)["clock_offset_ms"].is_null());
        h.failure();
        h.failure();
        let report = h.report(30);
        assert_eq!(report["consecutive_failures"], 2);
        assert!(report["rtt_ms"].is_null());
        h.success(sample);
        let report = h.report(30);
        assert_eq!(report["consecutive_failures"], 0);
        assert_eq!(report["successes"], 2);
        assert_eq!(report["failures"], 2);
        assert_eq!(report["clock_offset_ms"], -5000);
    }
}
