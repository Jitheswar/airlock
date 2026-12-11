use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Catchable tool error marshalled across the sandbox boundary.
/// Guest code receives this shape as a rejected promise reason (an `Error`
/// with extra fields), so `try/catch` works in JS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, Value>,
}

impl ToolError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), retryable: false, details: BTreeMap::new() }
    }
    pub fn retry(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { retryable: true, ..Self::new(code, message) }
    }
    pub fn with_detail(mut self, k: &str, v: Value) -> Self {
        self.details.insert(k.into(), v);
        self
    }
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}{}", self.code, self.message, if self.retryable { " (retryable)" } else { "" })
    }
}
impl std::error::Error for ToolError {}

pub type TResult<T> = Result<T, ToolError>;

pub fn err_validation(msg: impl Into<String>) -> ToolError {
    ToolError::new("validation", msg)
}
pub fn err_not_found(msg: impl Into<String>) -> ToolError {
    ToolError::new("not_found", msg)
}
pub fn err_blocked(msg: impl Into<String>) -> ToolError {
    ToolError::new("blocked", msg)
}
pub fn err_denied(msg: impl Into<String>) -> ToolError {
    ToolError::new("hitl_denied", msg)
}
