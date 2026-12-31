//! Log only fixed messages and explicitly approved attributes. Library errors
//! may contain URLs, addresses or credentials and never enter panel reports.
use super::now;
use crate::cli::RuntimeStatus;
use abyss_protocol::ReportLog;
use serde_json::json;
use std::{collections::VecDeque, sync::Mutex};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const LIMIT: usize = 100;
const PAUSE: usize = 60;

#[derive(Default)]
struct Tail {
    lines: VecDeque<ReportLog>,
    omitted: usize,
    pause: usize,
    accepted: u64,
    dropped: u64,
}

pub(super) struct Events {
    pub status: RuntimeStatus,
    tail: Mutex<Tail>,
}

fn timestamp() -> String {
    OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default()
}

fn failure(action: &str, code: Option<u16>) -> String {
    match code {
        Some(code) => format!("{action} request failed (HTTP {code})"),
        None => format!("{action} request failed"),
    }
}

impl Events {
    pub fn new(status: RuntimeStatus) -> Self {
        Self {
            status,
            tail: Mutex::default(),
        }
    }
    pub fn log(&self, level: &'static str, text: &'static str) {
        self.record(level, text.to_owned());
    }

    pub fn started(&self, auth: &abyss_panel::Credentials) {
        self.record(
            "info",
            format!(
                "abyssd starting version={} machine_id={}",
                super::VERSION,
                auth.machine_id
            ),
        );
    }

    pub fn report_accepted(&self, seq: u64) {
        self.record("debug", format!("report accepted seq={seq}"));
    }

    pub fn report_dropped(&self, seq: u64, code: Option<u16>) {
        let reason = failure("report", code);
        self.status.set_info(json!({"last_report_error":reason}));
        self.record("error", format!("{reason}, usage dropped seq={seq}"));
    }

    fn record(&self, level: &'static str, text: String) {
        let priority = |name: &str| match name {
            "debug" => 0,
            "warn" => 2,
            "error" => 3,
            _ => 1,
        };
        if priority(level) < priority(&self.status.log_level()) {
            return;
        }
        eprintln!("level={level} msg={text:?}");
        let mut tail = self.tail.lock().unwrap();
        if tail.lines.len() == LIMIT {
            tail.lines.pop_front();
            tail.omitted += 1;
        }
        tail.lines.push_back(ReportLog {
            at: now(),
            level: level.into(),
            text,
        });
    }

    pub fn take(&self) -> (Vec<ReportLog>, usize) {
        let mut tail = self.tail.lock().unwrap();
        if tail.pause > 0 {
            tail.pause -= 1;
            return (vec![], 0);
        }
        let mut lines = std::mem::take(&mut tail.lines);
        let written = tail.omitted + lines.len();
        if tail.omitted > 0 {
            if lines.len() == LIMIT {
                lines.pop_front();
            }
            lines.push_front(ReportLog {
                at: lines.front().map_or_else(now, |l| l.at),
                level: "warn".into(),
                text: format!("earlier log lines left out: {}", written - lines.len()),
            });
            tail.omitted = 0;
        }
        (lines.into(), written)
    }

    pub fn config_ok(&self) {
        self.status
            .set_info(json!({"last_config_ok":timestamp(),"last_config_error":""}));
    }

    pub fn config_failed(&self, code: Option<u16>) {
        let message = failure("configuration", code);
        self.status.set_info(json!({"last_config_error":message}));
        self.record("warn", message);
    }

    pub fn applied(&self, source: &str) {
        self.status.set_info(json!({"source":source,"applied_at":timestamp()}));
        self.log("info", "configuration applied");
    }

    pub fn failed(&self, code: Option<u16>) {
        let message = failure("report", code);
        self.status.set_info(json!({"last_report_error":message}));
        self.record("warn", format!("{message}, retaining deltas"));
    }

    pub fn settle(&self, accepted: bool, stripped: bool, written: usize) {
        let mut tail = self.tail.lock().unwrap();
        if !accepted || stripped {
            tail.omitted += written;
        }
        if accepted {
            if stripped {
                tail.pause = PAUSE;
            }
            tail.accepted += 1;
            self.status.set_info(
                json!({"last_report_ok":timestamp(),"last_report_error":"","reports_accepted":tail.accepted}),
            );
        } else {
            tail.dropped += 1;
            self.status.set_info(json!({"reports_dropped":tail.dropped}));
        }
    }
}
