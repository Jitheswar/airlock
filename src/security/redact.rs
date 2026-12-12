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
    static NAMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            "(?:{FIELD}$)|^(?i:pgpassword|mysql_pwd|sentry_dsn|redis_url|mongodb_uri|postgres(?:ql)?_url|slack_webhook_url|aws_shared_credentials_file|aws_web_identity_token_file)$|(?i)(?:^|_)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|credential|dsn)(?:$|_)"
        ))
        .unwrap()
    });
    NAMES.is_match(name)
}

pub(crate) fn sensitive_env(name: &str) -> bool {
    if sensitive(name) {
        return true;
    }
    if matches!(
        name,
        "SSH_AUTH_SOCK"
            | "GPG_AGENT_INFO"
            | "DOCKER_HOST"
            | "KUBECONFIG"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "http_proxy"
            | "https_proxy"
            | "all_proxy"
    ) {
        return true;
    }
    name.len() > 4
        && name.ends_with("_KEY")
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

// Match bare copies of the active provider keys and secret environment values
// even when the tool that returned them omitted the field name.
static KNOWN: LazyLock<RwLock<Vec<String>>> = LazyLock::new(|| {
    let mut values: Vec<String> = std::env::vars_os()
        .filter(|(k, _)| sensitive(&k.to_string_lossy()))
        .filter_map(|(_, v)| v.into_string().ok())
        .filter(|v| v.len() >= 8)
        .collect();
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values.dedup();
    RwLock::new(values)
});

pub(crate) fn register_secret(value: &str) {
    if value.len() >= 8 {
        let mut keys = KNOWN.write().unwrap();
        if !keys.iter().any(|k| k == value) {
            keys.push(value.into());
            keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        }
    }
}

static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN (?:(?:[A-Z0-9 ]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----.*?(?:-----END (?:(?:[A-Z0-9 ]+ )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|\z)").unwrap()
});

static CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&[
        // Provider tokens, including ones in an otherwise unlabelled line.
        r"(?-u:\b)(?:sk_live_|sk_test_|sk-|xai-|hf_|glpat-|gsk_|pypi-|AGE-SECRET-KEY-1|gh[pousr]_|github_pat_|xox[baprs]-|npm_|AIza|AKIA|ASIA|ya29\.)[a-zA-Z0-9_-]{12,}",
        r"(?-u:\b)eyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",
        r#"(?P<url>[a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@"']+:[^/\s@"']+@"#,
        r#"(?P<auth>(?i:Bearer|Basic)[ \t]+)[a-zA-Z0-9_./+=~-]{6,}"#,
        &format!(r#"(?P<field>(?:{FIELD}|[?&]key)["']?[ \t]*[:=][ \t]*(?:(?i:Bearer|Basic)[ \t]+)?)(?:"(?:\\.|[^"\\\n])*"|'[^'\n]*'|[^\s"'&,;}})]+)"#),
    ].join("|")).unwrap()
});

fn skip_field_value(text: &str, capture: &regex::Captures<'_>) -> bool {
    let Some(head) = capture.name("field") else {
        return false;
    };
    let val = &text[head.end()..capture.get(0).unwrap().end()];
    if val.starts_with(['"', '\'']) {
        return false;
    }
    if val.ends_with('(') || val.starts_with(['&', '*']) {
        return true;
    }
    matches!(
        val,
        "true"
            | "false"
            | "null"
            | "None"
            | "Some"
            | "undefined"
            | "String"
            | "str"
            | "bool"
            | "number"
            | "string"
            | "boolean"
            | "object"
            | "any"
            | "unknown"
            | "never"
            | "void"
            | "usize"
            | "isize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "f32"
            | "f64"
            | "Self"
            | "Vec"
            | "Option"
            | "Result"
            | "[REDACTED]"
    )
}

pub(crate) fn overlaps_redacted(input: &str, start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    if input.contains("PRIVATE KEY") {
        for m in PRIVATE.find_iter(input) {
            if m.start() < end && m.end() > start {
                return true;
            }
        }
    }
    for secret in KNOWN.read().unwrap().iter() {
        for (idx, _) in input.match_indices(secret) {
            if idx < end && idx + secret.len() > start {
                return true;
            }
        }
    }
    for (i, capture) in CREDENTIALS.captures_iter(input).enumerate() {
        if i == 512 {
            return true;
        }
        if skip_field_value(input, &capture) {
            continue;
        }
        let matched = capture.get(0).unwrap();
        if matched.start() < end && matched.end() > start {
            return true;
        }
    }
    false
}

pub fn redact(input: &str) -> Cow<'_, str> {
    let mut text = Cow::Borrowed(input);
    if input.contains("PRIVATE KEY") {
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
    let mut count = 0usize;
    for capture in CREDENTIALS.captures_iter(&text) {
        if skip_field_value(&text, &capture) {
            continue;
        }
        // A generated file full of repeated assignments should take bounded
        // work and cannot produce a larger redacted dump.
        if count == 512 {
            return Cow::Borrowed(MASK);
        }
        count += 1;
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

pub(crate) fn is_valid_base64(input: &str) -> bool {
    let mut non_ws = 0usize;
    let mut pad = 0usize;
    for b in input.bytes() {
        if matches!(b, b'\r' | b'\n' | b' ' | b'\t') {
            continue;
        }
        if b == b'=' {
            pad += 1;
            if pad > 2 {
                return false;
            }
            non_ws += 1;
            continue;
        }
        if pad > 0 || !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
            return false;
        }
        non_ws += 1;
    }
    non_ws > 0
}

pub(crate) fn scrub(value: &mut Value) {
    match value {
        Value::String(text) => clean(text),
        Value::Array(values) => values.iter_mut().for_each(scrub),
        Value::Object(map) => {
            let is_media = matches!(
                map.get("kind")
                    .or_else(|| map.get("type"))
                    .and_then(Value::as_str),
                Some("image" | "audio")
            ) && (map.contains_key("mime") || map.contains_key("mimeType"));
            let mut renamed = Vec::new();
            for (key, v) in map.iter_mut() {
                if is_media
                    && matches!(key.as_str(), "data" | "data_b64")
                    && v.as_str().is_some_and(is_valid_base64)
                {
                    continue;
                }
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
        let code = "let token = next();\nstruct User { password: String, ref_tok: &'a str }";
        assert_eq!(redact(code), code);
        assert!(sensitive("PGPASSWORD") && sensitive("MYSQL_PWD") && sensitive("OPENAI_API_KEY_PROD"));
        assert!(sensitive_env("SSH_AUTH_SOCK") && sensitive_env("OPENROUTER_KEY"));
        assert!(!sensitive("kv_key") && !sensitive("input_tokens"));
        let tokens = "sk_live_abcdefghijklmnop xai-abcdefghijklmnop";
        let masked_tokens = redact(tokens);
        assert!(!masked_tokens.contains("abcdefgh"), "{masked_tokens}");
        let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabcdef\n-----END PGP PRIVATE KEY BLOCK-----";
        assert_eq!(redact(pgp), MASK);
        register_secret("shared-prefix");
        register_secret("shared-prefix-longer-secret");
        assert_eq!(redact("shared-prefix-longer-secret"), MASK);
    }
}
