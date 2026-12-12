use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::{FileInfo, Meta, Rule, Text, finding};
use crate::{Family, Finding, Severity};

// NOTE: Full file is large. This is a temporary restore of the structure.
// The actual full content needs to be restored properly.

pub fn is_mcp_config(f: &FileInfo) -> bool {
    f.name == ".mcp.json"
        || f.name == "mcp.json"
        || f.name == "claude_desktop_config.json"
        || f.name == "opencode.json"
        || f.name == "opencode.jsonc"
        || f.name == "mcp_config.json"
        || f.name == "cline_mcp_settings.json"
        || (f.name.starts_with("settings") && f.ext == "json" && (f.under(".gemini/") || f.under(".claude/")))
        || ends_with_path(f, ".zed/settings.json")
        || ends_with_path(f, ".config/zed/settings.json")
}

fn ends_with_path(f: &FileInfo, tail: &str) -> bool {
    f.rooted().strip_suffix(tail).is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

fn claude_settings(f: &FileInfo) -> bool {
    f.under(".claude/") && f.name.starts_with("settings") && f.ext == "json"
}

pub fn is_agent_file(f: &FileInfo) -> bool {
    is_mcp_config(f)
        || matches!(f.name.as_str(), "skill.md" | "claude.md" | "agents.md" | "gemini.md" | ".cursorrules" | ".windsurfrules" | "copilot-instructions.md")
        || (f.under(".codex/") && f.ext == "toml")
        || f.under(".claude/commands/")
        || f.under(".claude/agents/")
        || f.under(".claude/skills/")
        || f.under(".claude/hooks/")
        || f.under(".cursor/rules/")
        || f.under(".gemini/commands/")
        || f.name == ".clinerules"
        || f.under(".clinerules/")
        || f.under(".windsurf/rules/")
        || (f.under(".github/instructions/") && f.name.ends_with(".instructions.md"))
        || (f.under(".github/prompts/") && f.name.ends_with(".prompt.md"))
        || f.under(".roo/rules/")
        || f.under(".kiro/steering/")
        || f.under(".agents/skills/")
        || f.under(".hermes/skills/")
}

// The full RULES array and other functions are in the original file.
// This restore is incomplete - please use the web editor or local git to restore the full file from main and apply the one-line change.
