use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

const TELEMETRY_MAX_SAMPLES: usize = 24;
const TELEMETRY_SAMPLE_MIN_GAP: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
struct TelemetrySample {
    ts: i64,
    rss_mib_x10: u32,
    cpu_x10: u16,
}

#[derive(Default)]
struct ServiceTelemetryState {
    last_pid: Option<i32>,
    last_cpu_ns: u64,
    last_sample_at: Option<Instant>,
    last_cpu_pct: Option<f64>,
    last_ring_at: Option<Instant>,
    samples: VecDeque<TelemetrySample>,
}

#[derive(Default)]
pub(super) struct TelemetryRing {
    services: HashMap<String, ServiceTelemetryState>,
}

impl TelemetryRing {
    pub(super) fn record(
        &mut self,
        sid: &str,
        pid: Option<i32>,
        rss_bytes: Option<u64>,
        cpu_ns: Option<u64>,
        direct_cpu_pct: Option<f64>,
    ) -> (Option<f64>, Vec<f64>) {
        let now_inst = Instant::now();
        let entry = self.services.entry(sid.to_string()).or_default();
        let mut cpu_pct = direct_cpu_pct.map(|v| (v * 10.0).round() / 10.0);

        if cpu_pct.is_none() {
            if let (Some(p), Some(ns)) = (pid.filter(|p| *p > 0), cpu_ns) {
                if entry.last_pid == Some(p) {
                    if let Some(prev_at) = entry.last_sample_at {
                        let elapsed = now_inst.saturating_duration_since(prev_at).as_secs_f64();
                        if elapsed >= 1.0 && ns >= entry.last_cpu_ns {
                            let d_ns = (ns - entry.last_cpu_ns) as f64;
                            let pct = ((d_ns / (elapsed * 1_000_000_000.0)) * 100.0)
                                .clamp(0.0, 1600.0);
                            let rounded = (pct * 10.0).round() / 10.0;
                            cpu_pct = Some(rounded);
                            entry.last_cpu_pct = cpu_pct;
                            entry.last_cpu_ns = ns;
                            entry.last_sample_at = Some(now_inst);
                        } else {
                            cpu_pct = entry.last_cpu_pct;
                        }
                    }
                } else {
                    entry.last_pid = Some(p);
                    entry.last_cpu_ns = ns;
                    entry.last_sample_at = Some(now_inst);
                    entry.last_cpu_pct = None;
                }
            } else {
                entry.last_pid = None;
                entry.last_cpu_ns = 0;
                entry.last_sample_at = None;
                entry.last_cpu_pct = None;
            }
        } else {
            entry.last_cpu_pct = cpu_pct;
        }

        let should_push = (rss_bytes.is_some() || cpu_pct.is_some())
            && (entry.samples.is_empty()
                || entry
                    .last_ring_at
                    .map(|at| now_inst.saturating_duration_since(at) >= TELEMETRY_SAMPLE_MIN_GAP)
                    .unwrap_or(true));
        if should_push {
            let rss_mib_x10 = rss_bytes
                .map(|b| (((b as f64 / 1_048_576.0) * 10.0).round()).clamp(0.0, u32::MAX as f64) as u32)
                .unwrap_or(0);
            let cpu_x10 = cpu_pct
                .map(|c| ((c * 10.0).round()).clamp(0.0, u16::MAX as f64) as u16)
                .unwrap_or(0);
            if entry.samples.len() >= TELEMETRY_MAX_SAMPLES {
                entry.samples.pop_front();
            }
            entry.samples.push_back(TelemetrySample {
                ts: chrono::Utc::now().timestamp(),
                rss_mib_x10,
                cpu_x10,
            });
            entry.last_ring_at = Some(now_inst);
        }

        let spark = if entry.samples.len() >= 2 {
            let skip = entry.samples.len().saturating_sub(16);
            entry
                .samples
                .iter()
                .skip(skip)
                .map(|s| s.rss_mib_x10 as f64 / 10.0)
                .collect()
        } else {
            Vec::new()
        };
        (cpu_pct, spark)
    }

    pub(super) fn prune_missing(&mut self, active_ids: &HashSet<String>) {
        self.services.retain(|id, _| active_ids.contains(id));
    }

    pub(super) fn history(&self, sid: &str) -> Vec<Value> {
        let Some(entry) = self.services.get(sid) else {
            return Vec::new();
        };
        entry
            .samples
            .iter()
            .map(|s| {
                json!({
                    "ts": s.ts,
                    "rss_mib": s.rss_mib_x10 as f64 / 10.0,
                    "cpu_pct": s.cpu_x10 as f64 / 10.0,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_ring_caps_history_and_computes_sparkline() {
        let mut ring = TelemetryRing::default();
        for i in 0..30 {
            if let Some(e) = ring.services.get_mut("svc.a") {
                e.last_ring_at = Some(Instant::now() - Duration::from_secs(20));
            }
            ring.record("svc.a", Some(123), Some((100 + i) * 1_048_576), Some(1_000_000), Some(1.5));
        }
        let hist = ring.history("svc.a");
        assert_eq!(hist.len(), TELEMETRY_MAX_SAMPLES);
        assert_eq!(hist.last().unwrap()["rss_mib"], json!(129.0));
        let (_, spark) = ring.record("svc.a", Some(123), Some(129 * 1_048_576), Some(1_000_000), Some(1.5));
        assert_eq!(spark.len(), 16);
    }
}
