//! Concise structured handoff enforced at completion:
//! what changed · what was checked · what still needs attention.

use crate::error::{TResult, ToolError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    #[serde(default)] pub what_changed: Vec<String>,
    #[serde(default)] pub what_checked: Vec<String>,
    #[serde(default)] pub needs_attention: Vec<String>,
}

impl Handoff {
    pub fn new(changed: &[&str], checked: &[&str], attention: &[&str]) -> Self {
        Self {
            what_changed: changed.iter().map(|s| s.to_string()).collect(),
            what_checked: checked.iter().map(|s| s.to_string()).collect(),
            needs_attention: attention.iter().map(|s| s.to_string()).collect(),
        }
    }
    /// Reject malformed or bloated handoffs so the context never fills with
    /// a novel-length summary. All three buckets are mandatory and concise.
    pub fn validate(&self) -> TResult<()> {
        if self.what_changed.is_empty() && self.what_checked.is_empty() && self.needs_attention.is_empty() {
            return Err(ToolError::new("validation", "handoff must include at least one non-empty list"));
        }
        for (name, items) in [("what_changed", &self.what_changed), ("what_checked", &self.what_checked), ("needs_attention", &self.needs_attention)] {
            if items.len() > 8 { return Err(ToolError::new("validation", format!("handoff.{name}: at most 8 items"))); }
            for item in items {
                if item.trim().is_empty() { return Err(ToolError::new("validation", format!("handoff.{name}: empty item"))); }
                if item.chars().count() > 240 { return Err(ToolError::new("validation", format!("handoff.{name}: item exceeds 240 chars"))); }
            }
        }
        Ok(())
    }
    pub fn render(&self) -> String {
        let line = |label: &str, items: &[String]| {
            if items.is_empty() { format!("- {label}: none") }
            else { format!("- {label}: {}", items.join("; ")) }
        };
        format!("HANDOFF\n{}\n{}\n{}",
            line("changed", &self.what_changed),
            line("checked", &self.what_checked),
            line("attention", &self.needs_attention))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handoff_renders_and_validates() {
        let h = Handoff::new(&["a.rs: fixed loop"], &["cargo test"], &["needs review"]);
        h.validate().unwrap();
        let r = h.render();
        assert!(r.starts_with("HANDOFF\n- changed:") && r.contains("- checked: cargo test") && r.contains("- attention: needs review"), "{r}");
        let bad = Handoff::new(&[""], &[], &[]);
        assert!(bad.validate().is_err());
        assert!(Handoff::default().validate().is_err());
        assert!(serde_json::from_str::<Handoff>(r#"{"what_changed":["ok"],"extra":1}"#).is_err());
    }
}
