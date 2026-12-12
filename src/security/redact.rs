//! Strip credentials before handing untrusted results to JS or writing session data.
//! Never run regex replacements over serialized events. Quoting and call IDs must
//! survive a round trip, including a quoted secret inside a log line.
use regex::Regex;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::{LazyLock, RwLock};

const MASK: &str = "[REDACTED]";
const FIELD: &str = r"(?i)(?:^|[_-]|(?-u:\b))(?:api[_-]?key|(?:access|private|secret|signing)[_-]?key(?:_id)?|(?:auth|access|refresh|session|id)[_-]?token|token|password|passwd|secret|credentials?|authorization|cookie|database_url)";

pub(crate) fn sensitive(name: &str) -> bool {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("{FIELD}$")).unwrap());
    NAMES.is_match(name)
}

// Match bare copies of the active provider keys and secret environment values
// even when the tool that returned them omitted the field name.
static KNOWN: LazyLock<RwLock<Vec<String>>> = LazyLock::new(|| {
    let values = std::env::vars_os()
        .filter(|(k, _)| sensitive(&k.to_string_lossy()))
        .filter_map(|(_, v)| v.into_string().ok())
        .filter(|v| v.len() >= 8)
        .collect();
    RwLock::new(values)
});

pub(crate) fn register_secret(value: &str) {
    if value.len() >= 8 {
        let mut keys = KNOWN.write().unwrap();
        if !keys.iter().any(|k| k == value) {
            keys.push(value.into());
        }
    }
}

static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\z)").unwrap()
});

static CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&[
        // Provider tokens, including ones in an otherwise unlabelled line.
        r"(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-|npm_|AIza|AKIA|ASIA|ya29\.)[a-zA-Z0-9_-]{12,}",
        r"eyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
        r#"(?P<url>[a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@"']+:[^/\s@"']+@"#,
        r#"(?P<auth>(?i:Bearer|Basic)[ \t]+)[a-zA-Z0-9_./+=~-]{6,}"#,
        &format!(r#"(?P<field>(?:{FIELD}|[?&]key)["']?[ \t]*[:=][ \t]*(?:(?i:Bearer|Basic)[ \t]+)?)(?:"(?:\\.|[^"\\\n])*"|'[^'\n]*'|[^\s"'&,;}})]+)"#),
    ].join("|")).unwrap()
});

pub fn redact(input: &str) -> Cow<'_, str> {
    let mut text = Cow::Borrowed(input);
    if input.contains("PRIVATE KEY-----") {
        if let Cow::Owned(s) = PRIVATE.replace_all(input, MASK) {
            text = Cow::Owned(s);
        }
    }
    for secret in KNOWN.read().unwrap().iter() {
        if text.contains(secret) {
            text = Cow::Owned(text.replace(secret, MASK));
        }
    }
    let mut output = String::new();
    let mut last = 0;
    for (i, capture) in CREDENTIALS.captures_iter(&text).enumerate() {
        // A generated file full of repeated assignments should take bounded
        // work and cannot produce a larger redacted dump.
        if i == 512 {
            return Cow::Borrowed(MASK);
        }
        let matched = capture.get(0).unwrap();
        output.push_str(&text[last..matched.start()]);
        last = matched.end();
        if let Some(url) = capture.name("url") {
            output.push_str(url.as_str());
            output.push_str(MASK);
            output.push('@');
        } else if let Some(head) = capture.name("field").or_else(|| capture.name("auth")) {
            output.push_str(head.as_str());
            let first = text.as_bytes()[head.end()];
            let quote = matches!(first, b'"' | b'\'');
            if quote {
                output.push(first as char);
            }
            output.push_str(MASK);
            if quote {
                output.push(first as char);
            }
        } else {
            output.push_str(MASK);
        }
    }
    if last == 0 {
        return text;
    }
    output.push_str(&text[last..]);
    Cow::Owned(output)
}

pub(crate) fn clean(text: &mut String) {
    if let Cow::Owned(s) = redact(text) {
        *text = s;
    }
}

pub(crate) fn scrub(value: &mut Value) {
    match value {
        Value::String(text) => clean(text),
        Value::Array(values) => values.iter_mut().for_each(scrub),
        Value::Object(map) => {
            let mut renamed = Vec::new();
            for (key, v) in map.iter_mut() {
                if sensitive(key) && !v.is_null() && !v.is_boolean() {
                    *v = Value::String(MASK.into());
                } else {
                    scrub(v);
                }
                if let Cow::Owned(name) = redact(key) {
                    renamed.push((key.clone(), name));
                }
            }
            for (old, new) in renamed {
                if let Some(v) = map.remove(&old) {
                    map.insert(new, v);
                }
            }
        }
        _ => (),
    }
}

pub(crate) fn clean_error(mut error: crate::ToolError) -> crate::ToolError {
    clean(&mut error.code);
    clean(&mut error.message);
    error.details.values_mut().for_each(scrub);
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credentials_are_removed_without_changing_diagnostics_or_counts() {
        register_secret("unlabelled-fixture-432");
        let mut data = json!({
            "log": "error: EXAMPLE_ACCESS_TOKEN=alpha456\nAuthorization: Bearer beta654\nunlabelled-fixture-432",
            "more": ["https://foo:p455@local.invalid/path?key=gamma765&debug=true", "ghp_123456789test456",
                "before\n-----BEGIN RSA PRIVATE KEY-----\nextra\n-----END RSA PRIVATE KEY-----\nafter",
                r#"{"apiKey":"delta 009", "port": 88}"#],
            "inner":{"client_secret":"epsilon", "password":"abc", "input_tokens":11},
            "unlabelled-fixture-432":"unsafe key"
        });
        scrub(&mut data);
        let text = data.to_string();
        for secret in [
            "alpha456",
            "beta654",
            "fixture-432",
            "p455",
            "gamma765",
            "ghp_",
            "extra",
            "delta",
            "epsilon",
            "abc",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        assert_eq!(data["inner"]["input_tokens"], 11);
        assert!(text.contains("debug=true") && text.contains("after") && text.contains("error:"));
        let original = data.clone();
        scrub(&mut data);
        assert_eq!(data, original);
        assert_eq!(redact(&"token=masked ".repeat(1000)), MASK);
        let untouched = "fn tokens() { let input_tokens = 44; } // see key: hash";
        assert!(matches!(redact(untouched), Cow::Borrowed(_)));
    }
}
