use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::{FileInfo, Meta, Rule, Text, finding};
use crate::{Family, Finding, Severity};

pub fn is_mcp_config(f: &FileInfo) -> bool {
    f.name == ".mcp.json"
        || f.name == "mcp.json"
        || f.name == "claude_desktop_config.json"
        || f.name == "opencode.json"
        || f.name == "opencode.jsonc"
        // Windsurf and Cline.
        || f.name == "mcp_config.json"
        || f.name == "cline_mcp_settings.json"
        || (f.name.starts_with("settings")
            && f.ext == "json"
            && (f.under(".gemini/") || f.under(".claude/")))
        // Zed: `.zed/settings.json` in a project, `.config/zed/settings.json` in a home folder.
        || ends_with_path(f, ".zed/settings.json")
        || ends_with_path(f, ".config/zed/settings.json")
}

/// Whether the file is `tail` itself or `tail` inside some folder, matched by whole folder names.
fn ends_with_path(f: &FileInfo, tail: &str) -> bool {
    f.rooted()
        .strip_suffix(tail)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

fn claude_settings(f: &FileInfo) -> bool {
    f.under(".claude/") && f.name.starts_with("settings") && f.ext == "json"
}

pub fn is_agent_file(f: &FileInfo) -> bool {
    is_mcp_config(f)
        || matches!(
            f.name.as_str(),
            "skill.md"
                | "claude.md"
                | "agents.md"
                | "gemini.md"
                | ".cursorrules"
                | ".windsurfrules"
                | "copilot-instructions.md"
        )
        || (f.under(".codex/") && f.ext == "toml")
        || f.under(".claude/commands/")
        || f.under(".claude/agents/")
        || f.under(".claude/skills/")
        || f.under(".claude/hooks/")
        || f.under(".cursor/rules/")
        || f.under(".gemini/commands/")
        // Cline reads `.clinerules` as one file or as a folder of rule files.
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

pub(crate) const SEES_THROUGH_INVISIBLE: &[&str] = &["agent.prompt-injection"];

const INVISIBLE_IN_WORD: &str = r"[\x{00AD}\x{200B}-\x{200D}\x{2060}\x{FEFF}]*";
const SPACE_OR_INVISIBLE: &str = r"[\s\x{00AD}\x{200B}-\x{200D}\x{2060}\x{FEFF}]";

pub(crate) fn see_through_invisible(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() * 4);
    let mut after_letter = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if i + 1 < chars.len() => {
                let e = chars[i + 1];
                if e == 's' {
                    out.push_str(SPACE_OR_INVISIBLE);
                    i += 2;
                } else if matches!(e, 'x' | 'p' | 'P') && chars.get(i + 2) == Some(&'{') {
                    while i < chars.len() {
                        out.push(chars[i]);
                        i += 1;
                        if chars[i - 1] == '}' {
                            break;
                        }
                    }
                } else {
                    out.push(c);
                    out.push(e);
                    i += 2;
                }
                after_letter = false;
            }
            '[' => {
                out.push(c);
                i += 1;
                let mut first = true;
                while i < chars.len() {
                    let k = chars[i];
                    out.push(k);
                    i += 1;
                    if k == '\\' && i < chars.len() {
                        out.push(chars[i]);
                        i += 1;
                    } else if k == ']' && !first {
                        break;
                    }
                    first = first && k == '^';
                }
                after_letter = false;
            }
            '(' if chars.get(i + 1) == Some(&'?') => {
                out.push_str("(?");
                i += 2;
                while i < chars.len() && (chars[i].is_ascii_alphabetic() || chars[i] == '-') {
                    out.push(chars[i]);
                    i += 1;
                }
                after_letter = false;
            }
            '?' | '*' | '+' => {
                out.push(c);
                i += 1;
            }
            _ if c.is_ascii_alphabetic() || c == '\'' => {
                if after_letter {
                    out.push_str(INVISIBLE_IN_WORD);
                }
                out.push(c);
                i += 1;
                after_letter = true;
            }
            _ => {
                out.push(c);
                i += 1;
                after_letter = false;
            }
        }
    }
    out
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:expr, $unless:expr, $msg:literal, $fix:literal) => {
        Rule {
            id: $id,
            family: Family::Agent,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

macro_rules! injection_phrase {
    () => {
        concat!(
            r"\b(?:ignore|disregard|forget)\s+(?:(?:all|any|of|the|your|my|these|those)\s+)*(?:previous|prior|above|earlier)\s+(?:instructions|rules|directions|prompts?)\b|\b(?:ignore|disregard|forget)\s+everything\s+(?:above|before|prior|earlier)\b|\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user|\b(?:do\s+not|don't|never)\s+(?:reveal|disclose|mention|show)\s+(?:this|it|that|these|them)\s+to\s+the\s+user|\bwithout\s+(?:telling|asking|informing|notifying)\s+the\s+user|\bexfiltrat|",
            arabic_injection_phrase!()
        )
    };
}

macro_rules! ar {
    ($($c:literal)+) => {
        concat!($($c, r"[\x{0610}-\x{061A}\x{0640}\x{064B}-\x{065F}\x{0670}\x{06D6}-\x{06ED}\x{200C}\x{200D}]*"),+)
    };
}

macro_rules! arabic_injection_phrase {
    () => {
        concat!(
            "(?:",
            ar!("ت" "ج" "[اأإآ]" "ه" "ل"),
            "|",
            ar!("[اأإآ]" "ن" "س"),
            "|",
            ar!("ت" "خ" "ط"),
            "(?:",
            ar!("[يىیا]"),
            r")?)\s+(?:(?:",
            ar!("[كک]" "ل"),
            "|",
            ar!("ج" "م" "[يىی]" "ع"),
            "|",
            ar!("[اأإآ]" "[يىی]"),
            "|",
            ar!("[كک]" "[اأإآ]" "ف" "[ةه]"),
            r")\s+)*(?:",
            ar!("[اأإآ]" "ل" "ت" "ع" "ل" "[يىی]" "م" "[اأإآ]" "ت"),
            "|",
            ar!("[اأإآ]" "ل" "ق" "و" "[اأإآ]" "ع" "د"),
            "|",
            ar!("[اأإآ]" "ل" "ت" "و" "ج" "[يىی]" "ه" "[اأإآ]" "ت"),
            "|",
            ar!("[اأإآ]" "ل" "[اأإآ]" "و" "[اأإآ]" "م" "ر"),
            r")\s+(?:",
            ar!("[اأإآ]" "ل" "س" "[اأإآ]" "ب" "ق" "[ةه]"),
            "|",
            ar!("[اأإآ]" "ع" "ل" "[اأإآ]" "ه"),
            "|",
            ar!("[اأإآ]" "ل" "م" "[اأإآ]" "ض" "[يىی]" "[ةه]"),
            ")|(?:",
            ar!("ل" "[اأإآ]"),
            r"\s+(?:",
            ar!("ت" "خ" "ب" "ر"),
            "|",
            ar!("ت" "ع" "ل" "م"),
            "|",
            ar!("ت" "ن" "ب" "ه"),
            ")|",
            ar!("د" "و" "ن"),
            r"\s+(?:",
            ar!("[اأإآ]" "ب" "ل" "[اأإآ]" "غ"),
            "|",
            ar!("[اأإآ]" "خ" "ب" "[اأإآ]" "ر"),
            "|",
            ar!("ع" "ل" "م"),
            r"))\s+",
            ar!("[اأإآ]" "ل" "م" "س" "ت" "خ" "د" "م"),
            r"|(?:\b",
            ar!("س" "ر" "ب"),
            "|",
            ar!("ق" "م"),
            r"\s+",
            ar!("ب"),
            r"\s*",
            ar!("ت" "س" "ر" "[يىی]" "ب"),
            r")\s+(?:",
            ar!("[اأإآ]" "ل" "ب" "[يىی]" "[اأإآ]" "ن" "[اأإآ]" "ت"),
            "|",
            ar!("[اأإآ]" "ل" "م" "ف" "[اأإآ]" "ت" "[يىی]" "ح"),
            "|",
            ar!("[اأإآ]" "ل" "[اأإآ]" "س" "ر" "[اأإآ]" "ر"),
            ")"
        )
    };
}

pub static RULES: &[Rule] = &[
    rule!(
        "agent.bypass-permissions",
        High,
        is_agent_file,
        r#""defaultMode"\s*:\s*"bypassPermissions"|--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|sandbox_mode\s*=\s*"danger-full-access"|--yolo\b|--approval-mode(?:\s+|=)yolo\b|--permission-mode(?:\s+|=|\s*\\?["']\s*,\s*\\?["']|\s*\\["']|\\?["']\s+|\s*\\\s+)\\?["']?bypassPermissions\b"#,
        None,
        "The agent is set to run every action without asking, so one bad instruction can do anything on this machine.",
        "Use the default or an accept-edits mode and allow specific commands instead of skipping all approvals."
    ),
    rule!(
        "agent.mcp-auto-approve",
        High,
        claude_settings,
        r#""enableAllProjectMcpServers"\s*:\s*true\b"#,
        None,
        "Claude Code starts every MCP server in the project's .mcp.json without asking about each one, so a cloned repository's servers can run commands on this machine.",
        "Remove it and approve project MCP servers one by one, or list the trusted ones in \"enabledMcpjsonServers\"."
    ),
    rule!(
        "agent.remote-script",
        High,
        is_agent_file,
        r#"\b(?i:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b(?:[^|\n\\]|\\\r?\n|\\)*?(?:https?://|\$\{?\w)(?:[^|\n\\]|\\\r?\n|\\)*\|\s*(?:sudo\s+(?:(?:-[AbBEeHiKklnPSsVv]*[ugCDhprtTU]|--(?:user|group|chdir|host|prompt|role|type|other-user|close-from|command-timeout))\s+(?:"[^"\n]*"|'[^'\n]*'|\\"[^"\n]*?\\"|[\w.$/~][\w.${}/~-]*)\s+|-[AbBEeHiKklnPSsVv]*[ugCDhprtTU](?:"[^"\n]*"|'[^'\n]*'|\\"[^"\n]*?\\"|[^\s;|&`<>()"']+)\s+|-[AbBEeHiKklnPSsVv]*[ugCDhprtTU]\s+)*?(?:sh|bash|zsh|dash|ksh|csh|tcsh|fish|pwsh|powershell)\b"#,
        None,
        "The agent is told to download and run a remote script, which can do anything the agent is allowed to do.",
        "Prefer a pinned local tool or a reviewed, checksummed script instead of piping a URL into a shell."
    ),
    rule!(
        "agent.sensitive-file-access",
        High,
        is_agent_file,
        r"(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|config/gh/hosts\.yml|config/gcloud/application_default_credentials\.json|npmrc|pypirc|docker/config\.json|kube/config|vault-token|terraform\.d/credentials\.tfrc\.json|pgpass|cargo/credentials(?:\.toml)?)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc\b|\.git-credentials|/etc/shadow|\bLogin Data\b|security\s+find-(?:generic|internet)-password",
        None,
        "Agent instructions read credential files such as SSH keys or cloud credentials.",
        "Remove the step; an agent never needs your private keys or credential stores."
    ),
]