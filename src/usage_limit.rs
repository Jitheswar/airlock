//! Only provider error envelopes can interrupt a turn for a quota reset.
//! Keep account information and echoed prompts out of errors and session logs.
use crate::ToolError;
use chrono::{DateTime, Local, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Window {
    FiveHour,
    Weekly,
    Other,
}

impl Window {
    pub(crate) fn from_id(id: &str) -> Self {
        match id {
            "five_hour" | "5h" => Self::FiveHour,
            "seven_day" | "weekly" | "7d" => Self::Weekly,
            _ if id.starts_with("seven_day_") => Self::Weekly,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageLimit {
    pub window: Window,
    pub reset_at: Option<DateTime<Utc>>,
}

impl UsageLimit {
    pub(crate) fn new(window: Window, reset_at: Option<DateTime<Utc>>) -> Self {
        Self { window, reset_at }
    }

    pub fn title(self) -> &'static str {
        match self.window {
            Window::FiveHour => "5-hour usage limit reached",
            Window::Weekly => "Weekly usage limit reached",
            Window::Other => "Usage limit reached",
        }
    }

    pub fn local_reset(self) -> Option<String> {
        self.reset_at.map(|at| {
            at.with_timezone(&Local)
                .format("%a %d %b %H:%M:%S %:z")
                .to_string()
        })
    }

    pub(crate) fn error(self) -> ToolError {
        let mut msg = self.title().to_owned();
        if let Some(reset) = self.local_reset() {
            msg.push_str(&format!(". Try again at {reset}."));
        }
        ToolError::new("usage_limit", msg).with_detail("usage_limit", json!(self))
    }

    pub fn from_error(err: &ToolError) -> Option<Self> {
        if err.code != "usage_limit" {
            return None;
        }
        serde_json::from_value(err.details.get("usage_limit")?.clone()).ok()
    }
}

/// Some CLIs report seconds, others milliseconds or RFC 3339.
pub(crate) fn timestamp(value: &Value, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let at = match value.as_i64().or_else(|| value.as_str()?.parse().ok()) {
        Some(n) if n >= 1_000_000_000_000 => DateTime::from_timestamp_millis(n)?,
        Some(n) => DateTime::from_timestamp(n, 0)?,
        None => value.as_str()?.parse().ok()?,
    };
    (at > now).then_some(at)
}

pub(crate) fn after(now: DateTime<Utc>, seconds: i64) -> Option<DateTime<Utc>> {
    (seconds > 0).then_some(())?;
    now.checked_add_signed(TimeDelta::try_seconds(seconds)?)
}

// Only called on HTTP 429. A billing failure can use the same status as
// temporary throttling, even behind a proxy that adds Retry-After.
pub(crate) fn http_limit(data: &Value) -> Option<UsageLimit> {
    let error = &data["error"];
    let reasons = [error["code"].as_str(), error["type"].as_str()];
    if reasons.iter().flatten().any(|reason| {
        matches!(
            *reason,
            "insufficient_quota"
                | "credits_required"
                | "billing_hard_limit_reached"
                | "invalid_api_key"
                | "billing_error"
                | "insufficient_credits"
        )
    }) {
        return None;
    }
    let now = Utc::now();
    let retry = data["retry_after"].as_str().and_then(|value| {
        if let Ok(seconds) = value.parse() {
            return after(now, seconds);
        }
        let at = DateTime::parse_from_rfc2822(value).ok()?.to_utc();
        (at > now).then_some(at)
    });
    let reset = timestamp(&error["resets_at"], now)
        .or_else(|| after(now, error["resets_in_seconds"].as_i64()?));
    let delay = error["details"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|detail| {
            let seconds = detail["retryDelay"]
                .as_str()?
                .strip_suffix('s')?
                .parse::<f64>()
                .ok()?;
            after(now, seconds.ceil() as i64)
        })
        .max();
    let at = retry.max(reset).max(delay);
    let known = reasons.iter().flatten().any(|reason| {
        matches!(
            *reason,
            "usage_limit_reached" | "rate_limit_exceeded" | "rate_limit_error"
        )
    });
    (known || at.is_some()).then_some(UsageLimit::new(Window::Other, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_429_uses_the_later_reset_and_excludes_billing_errors() {
        let later = Utc::now().timestamp() + 3600;
        let limit = http_limit(&json!({"retry_after":"15","error":{"resets_at":later}})).unwrap();
        assert_eq!(limit.reset_at.unwrap().timestamp(), later);
        let date = DateTime::from_timestamp(later, 0)
            .unwrap()
            .format("%a, %d %b %Y %T GMT")
            .to_string();
        assert_eq!(http_limit(&json!({"retry_after":date})), Some(limit));
        assert!(
            http_limit(&json!({"error":{"details":[{"retryDelay":"20.5s"}]}}))
                .unwrap()
                .reset_at
                .is_some()
        );
        assert!(http_limit(&json!({"error":{"type":"usage_limit_reached"}}))
            .unwrap()
            .reset_at
            .is_none());
        assert!(http_limit(
            &json!({"error":{"type":"insufficient_quota","code":"other"},"retry_after":"45"})
        )
        .is_none());
        assert!(
            http_limit(&json!({"error":{"message":"rate_limit_error"},"retry_after":"-1"}))
                .is_none()
        );
    }

    #[test]
    fn provider_times_are_unambiguous_and_in_the_future() {
        let now = "2026-02-02T00:00:00Z".parse().unwrap();
        let at = after(now, 30).unwrap();
        for value in [
            json!(at),
            json!(at.timestamp()),
            json!(at.timestamp_millis().to_string()),
        ] {
            assert_eq!(timestamp(&value, now), Some(at));
        }
        for value in [
            json!(now),
            json!(0),
            json!(-1),
            json!(i64::MAX),
            json!("soon"),
        ] {
            assert_eq!(timestamp(&value, now), None);
        }
        assert!(after(now, i64::MAX).is_none());
        assert!(after(now, -1).is_none());
        let limit = UsageLimit::new(Window::Weekly, Some(at));
        assert_eq!(UsageLimit::from_error(&limit.error()), Some(limit));
        assert_eq!(
            UsageLimit::from_error(&ToolError::new("auth", "rate_limit")),
            None
        );
    }
}
