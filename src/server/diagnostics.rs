use crate::http::{HttpRequest, HttpResponse};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Batch {
    id: String,
    at: u64,
    hours: u64,
    reports: BTreeMap<i64, Option<Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    hours: u64,
    agent_id: Option<i64>,
}

#[derive(Deserialize)]
struct Receipt {
    diagnostic_report: Option<Upload>,
}
#[derive(Deserialize)]
struct Upload {
    id: String,
    report: Value,
}

impl Batch {
    pub fn expire(&mut self, now: u64) {
        if now >= self.at.saturating_add(3600) {
            *self = Self::default();
        }
    }
    fn view(&self, full: bool) -> Value {
        if self.id.is_empty() {
            return json!({});
        }
        let agents = self
            .reports
            .iter()
            .map(|(id, r)| {
                let mut item = json!({"agent_id":id,"ready":r.is_some()});
                if full {
                    item["report"] = json!(r);
                }
                item
            })
            .collect::<Vec<_>>();
        json!({"id":self.id,"at":self.at,"hours":self.hours,"agents":agents})
    }
    pub fn admin(
        &mut self,
        req: &HttpRequest,
        id: Option<&str>,
        agents: &[i64],
        now: u64,
    ) -> HttpResponse {
        self.expire(now);
        if id.is_some_and(|s| s != self.id || s.is_empty()) {
            return HttpResponse::error(404, "Запрос истёк или заменён");
        }
        if req.method != "GET" && req.header("x-rustguard-action") != Some("diagnostics") {
            return HttpResponse::error(400, "invalid action");
        }
        match (req.method.as_str(), id) {
            ("GET", _) => {}
            ("DELETE", Some(_)) => *self = Self::default(),
            ("POST", None) => {
                let expected = if self.id.is_empty() { "none" } else { &self.id };
                if req.header("x-rustguard-previous") != Some(expected) {
                    return HttpResponse::error(409, "Запрос уже изменился. Обновите список.");
                }
                let Ok(input) = serde_json::from_slice::<Request>(&req.body) else {
                    return HttpResponse::error(400, "invalid request");
                };
                if !(1..=168).contains(&input.hours) {
                    return HttpResponse::error(400, "Допустимо от 1 до 168 часов");
                }
                let reports: BTreeMap<_, _> = agents
                    .iter()
                    .copied()
                    .filter(|a| input.agent_id.is_none_or(|x| x == *a))
                    .map(|a| (a, None))
                    .collect();
                if reports.is_empty() {
                    return HttpResponse::error(404, "Нет таких агентов");
                }
                *self = Self {
                    id: crate::crypto::random_hex(16),
                    hours: input.hours,
                    at: now,
                    reports,
                };
            }
            _ => return HttpResponse::error(405, "invalid method"),
        }
        HttpResponse::json(200, &self.view(id.is_some()))
    }
    // Called only after a successful authenticated sync. Never trust a client-supplied agent id.
    #[cfg(test)]
    pub fn sync(&mut self, agent: i64, body: &[u8], now: u64) -> Option<Value> {
        self.receive(agent, body, now, None)
    }
    pub fn receive(&mut self, agent: i64, body: &[u8], now: u64, gzip_size: Option<usize>) -> Option<Value> {
        self.expire(now);
        let slot = self.reports.get_mut(&agent)?;
        if slot.is_some() {
            return None;
        }
        let from = self.at.saturating_sub(self.hours * 3600);
        if let Ok(Receipt {
            diagnostic_report: Some(Upload { id, report }),
        }) = serde_json::from_slice(body)
            && id == self.id
            && let Some(mut report) = (if gzip_size.is_some() { Some(report) } else { guard_core::diagnostic_wire::decode(report) })
            && report["from"] == from
            && report["to"] == self.at
            && report["debug_enabled"].is_boolean()
            && report["truncated"].is_boolean()
            && matches!(
                report["status"].as_str(),
                Some("ok" | "partial" | "unavailable")
            )
            && report["version"].is_string()
            && report["lines"]
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string))
            && report.to_string().len() <= guard_core::diagnostic_wire::RAW_LIMIT
        {
            report["gzip_bytes"] = json!(gzip_size);
            *slot = Some(report);
            return None;
        }
        Some(json!({"id":self.id,"from":from,"to":self.at,"zlib":true,"gzip":true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_reports_to_agents_and_time() {
        let mut b = Batch {
            id: "abc".into(),
            at: 7200,
            hours: 1,
            reports: BTreeMap::from([(1, None), (3, None)]),
        };
        let body=json!({"diagnostic_report":{"id":"abc","report":{"from":3600,"to":7200,"status":"ok","version":"0.5.6","debug_enabled":false,"truncated":false,"lines":["test"]}}}).to_string();
        assert!(b.sync(2, body.as_bytes(), 7201).is_none());
        assert!(
            b.sync(1, body.replace("abc", "old").as_bytes(), 7201)
                .is_some()
        );
        assert!(b.sync(1, body.as_bytes(), 7201).is_none());
        assert!(b.reports[&1].is_some() && b.reports[&3].is_none());
        assert_eq!(b.sync(3, b"{}", 7201).unwrap()["zlib"], true);
        let packed = guard_core::diagnostic_wire::encode(
            b.reports[&1].clone().unwrap(), guard_core::diagnostic_wire::WIRE_LIMIT, true
        ).unwrap();
        let upload = json!({"diagnostic_report":{"id":"abc","report":packed}});
        assert!(b.sync(3, upload.to_string().as_bytes(), 7202).is_none());
        assert_eq!(b.reports[&1], b.reports[&3]);
        assert!(!b.view(false).to_string().contains("test"));
        assert!(b.sync(3, b"{}", 10800).is_none());
        assert!(b.reports.is_empty());
    }
}
