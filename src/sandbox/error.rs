use crate::ToolError;
use rquickjs::CaughtError;
use serde_json::json;

pub(super) fn resources() -> ToolError {
    ToolError::new(
        "resource_limit",
        "Too many calls or too much data in one exec. Split the work into smaller steps.",
    )
}

pub(super) fn memory() -> ToolError {
    ToolError::new(
        "memory_limit",
        "QuickJS ran out of memory. Read or process a smaller chunk.",
    )
}

pub(super) fn cpu() -> ToolError {
    ToolError::new(
        "cpu_limit",
        "JavaScript exceeded its CPU budget. Bound loops or split the work.",
    )
}

pub(super) fn timeout() -> ToolError {
    ToolError::new(
        "timeout",
        "Execution time limit reached. Split the work into shorter steps.",
    )
}

// Guest exception strings (including stack and code) are untrusted. Preserve
// one useful location and genuine broker errors, never the wrapper or stack.
pub(super) fn exception(
    error: CaughtError<'_>,
    lookup: &dyn Fn(u64) -> Option<ToolError>,
) -> ToolError {
    let ex = match error {
        CaughtError::Error(rquickjs::Error::Allocation) => return memory(),
        CaughtError::Error(_) => {
            return ToolError::new(
                "js_error",
                "Could not run this script. Check its syntax and size.",
            )
        }
        CaughtError::Value(value) => {
            let message = value
                .as_string()
                .and_then(|s| s.to_string().ok())
                .unwrap_or_default();
            return ToolError::new("js_error", brief(&message));
        }
        CaughtError::Exception(ex) => ex,
    };
    let message = ex.get::<_, String>("message").unwrap_or_default();
    if message == "out of memory" {
        return memory();
    }
    if message.contains("stack overflow") || message.contains("Maximum call stack size") {
        return ToolError::new(
            "stack_limit",
            "JavaScript stack limit reached. Replace deep recursion with a loop.",
        );
    }
    if let Ok(raw_id) = ex.get::<_, f64>("__airlock_err_id") {
        if raw_id.is_finite()
            && raw_id >= 1.0
            && raw_id.fract() == 0.0
            && raw_id <= u64::MAX as f64
        {
            if let Some(genuine) = lookup(raw_id as u64) {
                if ex.get::<_, String>("code").ok().as_deref() == Some(genuine.code.as_str()) {
                    return genuine;
                }
            }
        }
    }
    let message = brief(&message);
    if let Ok(code) = ex.get::<_, String>("code") {
        if !code.is_empty()
            && code.len() <= 48
            && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let mut error = ToolError::new(code, message);
            error.retryable = ex.get::<_, bool>("retryable").unwrap_or(false);
            return error;
        }
    }
    let name = ex.get::<_, String>("name").unwrap_or_default();
    let code = match name.as_str() {
        "SyntaxError" => "js_syntax",
        "TypeError" => "js_type",
        "ReferenceError" => "js_reference",
        "RangeError" => "js_range",
        _ => "js_error",
    };
    let mut error = ToolError::new(code, message);
    if let Ok(stack) = ex.get::<_, String>("stack") {
        if let Some((_, frame)) = stack.split_once("eval_script:") {
            let mut location = frame.split(|c: char| !c.is_ascii_digit());
            if let Some(line) = location
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| *n > 1)
            {
                error = error.with_detail("line", json!(line - 1));
                if let Some(column) = location.next().and_then(|s| s.parse::<usize>().ok()) {
                    error = error.with_detail("column", json!(column));
                }
            }
        }
    }
    error
}

fn brief(message: &str) -> String {
    let message = crate::security::redact(message);
    let first = message.lines().next().unwrap_or("").trim();
    if first.is_empty() {
        return "Script failed. Throw an Error with a short message.".into();
    }
    let mut message: String = first[..first.floor_char_boundary(320)]
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if first.len() > 320 {
        message.push('…');
    }
    message
}
