//! Inspect only CLI diagnostics. Assistant text, tool results and stderr can
//! contain arbitrary copies of the user's conversation.
use super::Vendor;
use crate::usage_limit::{after, timestamp, UsageLimit, Window};
use chrono::{DateTime, Local, NaiveDateTime, NaiveTime, TimeDelta, TimeZone, Utc};
use serde_json::Value;

pub(super) fn rejected(vendor: Vendor, output: &str, failed: bool) -> Option<UsageLimit> {
    let now = Utc::now();
    let mut lines = output
        .lines()
        .rev()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    let last: Value = lines.next()?;
    match vendor {
        Vendor::Codex if last["type"] == "turn.failed" => {
            let message = last["error"]["message"].as_str()?;
            if !message.starts_with("You’ve hit your usage limit")
                && !message.starts_with("You've hit your usage limit")
            {
                return None;
            }
            let at = message.rsplit_once("try again at ").and_then(|(_, date)| {
                codex_reset(date.trim_end_matches('.'), now.with_timezone(&Local))
            });
            Some(UsageLimit::new(Window::Other, at))
        }
        Vendor::Claude if failed || (last["type"] == "result" && last["is_error"] == true) => {
            let mut limit = None;
            for event in std::iter::once(last).chain(lines) {
                if event["type"] == "rate_limit_event" {
                    let info = &event["rate_limit_info"];
                    if info["status"] != "rejected" {
                        continue;
                    }
                    if info["errorCode"] == "credits_required" {
                        return None;
                    }
                    let window =
                        Window::from_id(info["rateLimitType"].as_str().unwrap_or_default());
                    let reset_at = timestamp(&info["resetsAt"], now);
                    if limit.is_none_or(|old: UsageLimit| old.reset_at <= reset_at) {
                        limit = Some(UsageLimit::new(window, reset_at));
                    }
                } else if event["type"] == "assistant" && event["error"] == "rate_limit" {
                    limit.get_or_insert(UsageLimit::new(Window::Other, None));
                }
            }
            limit
        }
        Vendor::Gemini if last["event"] == "result" && last["result"]["status"] != "SUCCESS" => {
            let result = &last["result"];
            let error = &result["error"];
            let exhausted = [
                &error["code"],
                error,
                &result["error_message"],
                &result["message"],
            ]
            .iter()
            .filter_map(|v| v.as_str())
            .any(|s| {
                let s = s.to_ascii_lowercase();
                s.contains("quota_exceeded")
                    || s.contains("quota_exhausted")
                    || s.contains("quota exceeded")
                    || s.contains("quota exhausted")
                    || s.contains("exhausted your quota")
                    || s.contains("usage limit reached")
            });
            exhausted.then(|| {
                UsageLimit::new(
                    Window::Other,
                    timestamp(&error["reset_time"], now)
                        .or_else(|| timestamp(&result["reset_time"], now)),
                )
            })
        }
        _ => None,
    }
}

// Codex prints today's local time or a dated time, with no seconds. Wait
// through that minute. Missing or ambiguous wall times need a user choice.
fn codex_reset<T: TimeZone>(date: &str, now: DateTime<T>) -> Option<DateTime<Utc>> {
    let local = if let Ok(time) = NaiveTime::parse_from_str(date, "%I:%M %p") {
        now.date_naive().and_time(time)
    } else {
        let (day, rest) = date.split_once(',')?;
        let day = day.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        NaiveDateTime::parse_from_str(&format!("{day},{rest}"), "%b %d, %Y %I:%M %p").ok()?
    };
    let at = now
        .timezone()
        .from_local_datetime(&local)
        .single()?
        .to_utc()
        .checked_add_signed(TimeDelta::minutes(1))?;
    (at > now).then_some(at)
}

pub(super) fn gemini_usage(output: &str) -> Option<UsageLimit> {
    let data: Value = serde_json::from_str(output).ok()?;
    let now = Utc::now();
    let quota = data["quota"].as_object()?;
    quota
        .iter()
        .filter_map(|(name, bucket)| {
            let window = Window::from_id(name.strip_prefix("gemini-")?);
            if bucket["disabled"] == true
                || (bucket["remaining_fraction"].as_f64().is_none_or(|v| v > 0.0)
                    && bucket["remaining_amount"].as_f64().is_none_or(|v| v > 0.0))
            {
                return None;
            }
            let at = timestamp(&bucket["reset_time"], now)
                .or_else(|| after(now, bucket["reset_in_seconds"].as_i64()?));
            Some(UsageLimit::new(window, at))
        })
        .max_by_key(|limit| limit.reset_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn codex_local_times_can_cross_dates() {
        let now = DateTime::parse_from_rfc3339("2026-12-12T21:43:32+05:30").unwrap();
        let expected = |date: &str| Some(date.parse::<DateTime<Utc>>().unwrap());
        assert_eq!(
            codex_reset("9:43 PM", now),
            expected("2026-12-12T16:14:00Z")
        );
        assert_eq!(
            codex_reset("Dec 15th, 2026 9:43 PM", now),
            expected("2026-12-15T16:14:00Z")
        );
        assert_eq!(
            codex_reset("Jan 1st, 2027 12:00 AM", now),
            expected("2026-12-31T18:31:00Z")
        );
        assert_eq!(codex_reset("9:40 PM", now), None);
        assert_eq!(codex_reset("tomorrow", now), None);
    }

    #[test]
    fn only_real_codex_failures_can_pause() {
        let text = "You’ve hit your usage limit. private account info or try again at 9:43 PM.";
        let event = json!({"type":"turn.failed","error":{"message":text}});
        let limit = rejected(Vendor::Codex, &event.to_string(), true).unwrap();
        assert!(!limit.error().to_value().to_string().contains("private"));
        let fake = json!({"type":"item.completed","item":{"text":event.to_string()}});
        assert!(rejected(Vendor::Codex, &fake.to_string(), true).is_none());
        assert!(rejected(
            Vendor::Codex,
            r#"{"type":"turn.failed","error":{"message":"login"}}"#,
            true
        )
        .is_none());
    }

    #[test]
    fn claude_only_blocks_on_rejection_and_honors_the_longest_window() {
        let reset = Utc::now().timestamp() + 600;
        let rejected_event = |id, at| {
            json!({"type":"rate_limit_event","rate_limit_info":{
            "status":"rejected","rateLimitType":id,"resetsAt":at}})
        };
        let short = rejected_event("five_hour", reset);
        let week = rejected_event("seven_day_sonnet", reset + 3600);
        let fail = r#"{"type":"result","is_error":true,"result":"private"}"#;
        let limit = rejected(Vendor::Claude, &format!("{week}\n{short}\n{fail}"), false).unwrap();
        assert_eq!(limit.window, Window::Weekly);
        assert_eq!(limit.reset_at.unwrap().timestamp(), reset + 3600);
        assert_eq!(
            rejected(Vendor::Claude, &short.to_string(), true)
                .unwrap()
                .window,
            Window::FiveHour
        );
        let assistant = r#"{"type":"assistant","error":"rate_limit"}"#;
        assert_eq!(
            rejected(Vendor::Claude, &format!("{assistant}\n{fail}"), true)
                .unwrap()
                .reset_at,
            None
        );
        assert!(rejected(
            Vendor::Claude,
            &format!("{short}\n{{\"type\":\"result\",\"is_error\":false}}"),
            false
        )
        .is_none());
        let mut bill = week;
        bill["rate_limit_info"]["errorCode"] = json!("credits_required");
        assert!(rejected(
            Vendor::Claude,
            &format!("{bill}\n{assistant}\n{fail}"),
            true
        )
        .is_none());
        assert!(rejected(
            Vendor::Claude,
            &short.to_string().replace("rejected", "allowed_warning"),
            true
        )
        .is_none());
    }

    #[test]
    fn gemini_checks_only_exhausted_active_buckets() {
        let data = json!({"quota":{
            "other-weekly":{"remaining_amount":0,"reset_in_seconds":9999},
            "gemini-5h":{"remaining_fraction":0.0,"reset_in_seconds":30},
            "gemini-weekly":{"remaining_amount":0,"reset_in_seconds":3600},
            "gemini-disabled":{"disabled":true,"remaining_amount":0,"reset_in_seconds":10000},
            "gemini-custom":{"remaining_fraction":0.2,"reset_in_seconds":7200},
            "gemini-missing":{"reset_in_seconds":7200}
        }});
        assert_eq!(
            gemini_usage(&data.to_string()).unwrap().window,
            Window::Weekly
        );
        let event = json!({"event":"result","result":{"status":"ERROR","error":{"code":"NON_RETRYABLE_QUOTA_EXCEEDED"}}});
        assert!(rejected(Vendor::Gemini, &event.to_string(), true).is_some());
        assert!(rejected(
            Vendor::Gemini,
            &event.to_string().replace("ERROR", "SUCCESS"),
            false
        )
        .is_none());
        let with_warning = "{\"type\":\"turn.failed\",\"error\":{\"message\":\"You've hit your usage limit.\"}}\nWarning: ignored";
        assert!(rejected(Vendor::Codex, with_warning, true).is_some());
    }
}
