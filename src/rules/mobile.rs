use super::{FileInfo, Rule};
use crate::{Family, Severity};

fn debug_source_set(f: &FileInfo) -> bool {
    let rel = f.rel.to_ascii_lowercase();
    let mut dirs: Vec<&str> = rel.split('/').collect();
    dirs.pop();
    dirs.windows(2).any(|w| w == ["src", "debug"])
}
fn manifest(f: &FileInfo) -> bool {
    f.name == "androidmanifest.xml"
}
fn release_manifest(f: &FileInfo) -> bool {
    manifest(f) && !debug_source_set(f)
}
fn gradle_build(f: &FileInfo) -> bool {
    f.name == "build.gradle" || f.name == "build.gradle.kts"
}
fn debuggable_files(f: &FileInfo) -> bool {
    release_manifest(f) || gradle_build(f)
}
fn net_config(f: &FileInfo) -> bool {
    f.ext == "xml" && !debug_source_set(f)
}
fn android_code(f: &FileInfo) -> bool {
    f.ext_in(&["java", "kt"])
}
fn js_code(f: &FileInfo) -> bool {
    f.ext_in(&["js", "jsx", "ts", "tsx"])
}
fn plist(f: &FileInfo) -> bool {
    f.ext == "plist"
}
// An Expo app has no Info.plist in the repo: it sets App Transport Security under `ios.infoPlist`
// in `app.json` or `app.config.js|ts`, and the build writes that into the real Info.plist. The
// same files turn on Android cleartext through the `expo-build-properties` plugin, which the
// build writes into the manifest, so they are read for that too.
pub(crate) fn expo_config(f: &FileInfo) -> bool {
    matches!(
        f.name.as_str(),
        "app.json" | "app.config.js" | "app.config.ts"
    )
}
fn plist_or_expo(f: &FileInfo) -> bool {
    plist(f) || expo_config(f)
}
fn app_code(f: &FileInfo) -> bool {
    f.ext_in(&["swift", "m", "dart", "js", "jsx", "ts", "tsx", "kt", "java"])
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:literal, $unless:expr, $msg:literal, $fix:literal) => {
        Rule {
            id: $id,
            family: Family::Mobile,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

pub static RULES: &[Rule] = &[
    rule!(
        "mobile.android-debuggable",
        High,
        debuggable_files,
        r#"android:debuggable\s*=\s*["']true["']|\bdebuggable\s*(?:=\s*)?true\b|\bisDebuggable\s*=\s*true\b"#,
        None,
        "The app is debuggable; anyone with the APK can attach a debugger and read its memory.",
        "Remove android:debuggable, or the debuggable flag from the release build type; the build system sets it for debug builds only."
    ),
    rule!(
        "mobile.android-allow-backup",
        Low,
        manifest,
        r#"android:allowBackup\s*=\s*["']true["']"#,
        None,
        "App data can be copied off the device with adb backup.",
        "Set android:allowBackup=\"false\" or exclude sensitive files with backup rules."
    ),
    rule!(
        "mobile.android-cleartext",
        Medium,
        net_config,
        r#"android:usesCleartextTraffic\s*=\s*["']true["']|cleartextTrafficPermitted\s*=\s*["']true["']"#,
        None,
        "Plain HTTP traffic is allowed, so data can be read or changed on the network.",
        "Use HTTPS everywhere; allow cleartext only for specific debug domains."
    ),
    // Expo: `usesCleartextTraffic: true` as an object key (quoted or not) in the app config.
    // The key must sit where a key sits — after `{`, `,` or at the start of a line — and
    // `ExpoMask` drops a key that is really inside a string or a comment, where a
    // comma or brace in the prose would otherwise satisfy that prefix. Whitespace around the
    // colon may cross lines: that layout is valid JSON. Comments may sit in any of the three
    // gaps (`{ /* note */ usesCleartextTraffic: /* enabled */ true }` still enables it).
    rule!(
        "mobile.android-cleartext",
        Medium,
        expo_config,
        r#"(?m)(?:^|[{,])(?:[ \t\r\n]|//[^\n]*|/\*(?:[^*]|\*+[^*/])*\*+/)*['"]?usesCleartextTraffic['"]?(?:[ \t\r\n]|//[^\n]*|/\*(?:[^*]|\*+[^*/])*\*+/)*:(?:[ \t\r\n]|//[^\n]*|/\*(?:[^*]|\*+[^*/])*\*+/)*true\b"#,
        None,
        "Plain HTTP traffic is allowed, so data can be read or changed on the network.",
        "Use HTTPS everywhere; allow cleartext only for specific debug domains."
    ),
    rule!(
        "mobile.android-exported-provider",
        High,
        manifest,
        r#"<provider\b[^>]*android:exported\s*=\s*["']true["'][^>]*>"#,
        Some(r"android:(?:[Pp]ermission|[Rr]ead[Pp]ermission)"),
        "A content provider is exported with no permission, so any app on the device can read its data.",
        "Set android:exported=\"false\", or protect it with android:permission."
    ),
    rule!(
        "mobile.webview-js-bridge",
        Medium,
        android_code,
        r"\baddJavascriptInterface\s*\(",
        None,
        "Native methods are exposed to JavaScript in a WebView; any page it loads can call them.",
        "Load only trusted local content in that WebView, or remove the bridge."
    ),
    // Java and Kotlin: only the setter call or `= true` turns it on; a bare name is a getter read,
    // a comment or a string there.
    rule!(
        "mobile.webview-file-access",
        High,
        android_code,
        r"setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true\b|\ballow(?:Universal|File)AccessFromFileURLs\s*=\s*true\b",
        None,
        "A WebView lets file:// pages read other files and origins.",
        "Leave these settings false (the default)."
    ),
    // React Native: a bare `<WebView allowFileAccessFromFileURLs />` prop is `true`.
    rule!(
        "mobile.webview-file-access",
        High,
        js_code,
        r"(?m)setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true|\ballow(?:Universal|File)AccessFromFileURLs(?:\s*=\s*(?:\{\s*true\s*\}|true\b)|[ \t]*(?:/>|>|$)|[ \t]+[a-zA-Z_])",
        None,
        "A WebView lets file:// pages read other files and origins.",
        "Leave these settings false (the default)."
    ),
    rule!(
        "mobile.world-readable",
        High,
        android_code,
        r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b|\bset(?:Readable|Writable|Executable)\s*\(\s*true\s*,\s*false\s*\)",
        None,
        "A file or preferences store is readable or writable by every app on the device.",
        "Use MODE_PRIVATE and a FileProvider to share specific files, and pass ownerOnly true to File.setReadable, setWritable and setExecutable."
    ),
    rule!(
        "mobile.ios-ats-disabled",
        High,
        plist_or_expo,
        r#"<key>(?:NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?|NS(?:Temporary)?ExceptionAllowsInsecureHTTPLoads)</key>\s*(?:<true\s*/>|<true>\s*</true>)|\bNS(?:AllowsArbitraryLoads(?:InWebContent|ForMedia)?|(?:Temporary)?ExceptionAllowsInsecureHTTPLoads)['"]?\s*:\s*true\b"#,
        None,
        "App Transport Security is off, so the app may load anything over plain HTTP.",
        "Remove NSAllowsArbitraryLoads and add narrow exceptions per domain if needed."
    ),
    rule!(
        "mobile.insecure-storage",
        Medium,
        app_code,
        r#"UserDefaults[^\n]*\.set(?:Value)?\((?:"([^"\n]{2,})")?[^\n]*forKey:\s*"[^"]*(?i:token|password|secret|jwt|session|pin)|(?i:prefs|preferences)\.set(?:String)?\(\s*['"][^'"]*(?i:token|password|secret|jwt|pin)(?:[^'"\n]*['"]\s*,\s*['"]([^'"\n]{2,})['"])?|(?:\.edit\(\)|\.edit\s*\{|\beditor\b)[^\n]*\bputString\(\s*"[^"]*(?i:token|password|secret|jwt)(?:[^"\n]*"\s*,\s*"([^"\n]{2,})")?|(?:AsyncStorage|localStorage|sessionStorage)\.setItem\(\s*['"][^'"]*(?i:token|password|secret|jwt|session)(?:[^'"\n]*['"]\s*,\s*['"]([^'"\n]{2,})['"])?"#,
        None,
        "A token or password is saved in plain storage that other code, backups or XSS can read.",
        "Use the Keychain (iOS), EncryptedSharedPreferences/Keystore (Android), flutter_secure_storage, or an httpOnly cookie on the web."
    ),
];

const EXPO_CLEARTEXT_KEY: &str = "usesCleartextTraffic";

/// The offset of the key in an Expo cleartext match. A comment in one of the gaps may name
/// the key itself (`{ /* usesCleartextTraffic */ usesCleartextTraffic: true }`), so the key
/// is the occurrence whose tail is the quoted-or-not colon and `true` that end the match,
/// not simply the first occurrence. The finding is reported on the key's line, however many
/// lines the gaps before it span.
pub(crate) fn expo_cleartext_key_at(match_start: usize, matched: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(rel) = matched[from..].find(EXPO_CLEARTEXT_KEY) {
        let at = from + rel;
        if expo_key_tail(&matched[at + EXPO_CLEARTEXT_KEY.len()..]) {
            return Some(match_start + at);
        }
        from = at + EXPO_CLEARTEXT_KEY.len();
    }
    matched.find(EXPO_CLEARTEXT_KEY).map(|i| match_start + i)
}

/// Whether `rest` is exactly the tail of an Expo cleartext match after the key: an optional
/// closing quote, a gap of whitespace and comments, the colon, another gap, and `true`.
fn expo_key_tail(rest: &str) -> bool {
    let b = rest.as_bytes();
    let mut i = 0;
    if matches!(b.get(i), Some(b'\'' | b'"')) {
        i += 1;
    }
    i = skip_js_gap(b, i);
    if b.get(i) != Some(&b':') {
        return false;
    }
    i = skip_js_gap(b, i + 1);
    &rest[i..] == "true"
}

/// Skip whitespace and `//` / `/* */` comments starting at `i`.
fn skip_js_gap(b: &[u8], mut i: usize) -> usize {
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            i += 2;
            while i < b.len() && !b[i..].starts_with(b"*/") {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            return i;
        }
    }
}

/// The string, comment and regex-literal spans of an Expo config, walked once per file.
/// Whether an Expo `usesCleartextTraffic` key sits inside one of those spans rather than in
/// the config itself: a description such as `"Example, usesCleartextTraffic: true"`, a
/// trailing `// { usesCleartextTraffic: true }`, or an unstarred block-comment body line. The
/// one string that does count is the quoted key itself, whose contents are exactly the key.
/// Spans are walked in order, so a `//` inside a string (a URL) opens no comment, a quote
/// inside a comment opens no string, and a backtick inside a regex literal (`/`/g`) opens no
/// template string. Computing the spans once keeps a file full of candidate lines inside one
/// block comment from being rescanned for every candidate.
pub(crate) struct ExpoMask {
    /// (start, end, is_string) in source order; only a string can be the quoted key.
    spans: Vec<(usize, usize, bool)>,
}

impl ExpoMask {
    pub(crate) fn new(src: &str) -> Self {
        let b = src.as_bytes();
        let mut spans = Vec::new();
        let mut i = 0;
        // Whether the previous significant token can end an expression, which is what tells
        // a regex literal (`= /`/g`) from a division (`a / b`).
        let mut prev_value = false;
        while i < b.len() {
            let c = b[i];
            if c.is_ascii_whitespace() {
                i += 1;
            } else if b[i..].starts_with(b"//") {
                let mut end = i + 2;
                while end < b.len() && b[end] != b'\n' {
                    end += 1;
                }
                spans.push((i, end, false));
                i = end;
            } else if b[i..].starts_with(b"/*") {
                let mut end = i + 2;
                while end < b.len() && !b[end..].starts_with(b"*/") {
                    end += 1;
                }
                let end = (end + 2).min(b.len());
                spans.push((i, end, false));
                i = end;
            } else if matches!(c, b'"' | b'\'' | b'`') {
                let mut end = i + 1;
                while end < b.len() && b[end] != c && (c == b'`' || b[end] != b'\n') {
                    end += if b[end] == b'\\' { 2 } else { 1 };
                }
                let end = end.min(b.len());
                let end = if end < b.len() && b[end] == c {
                    end + 1
                } else {
                    end
                };
                spans.push((i, end, true));
                i = end.max(i + 1);
                prev_value = true;
            } else if c == b'/' && !prev_value {
                match js_regex_end(b, i) {
                    Some(end) => {
                        spans.push((i, end, false));
                        i = end;
                        prev_value = true;
                    }
                    None => {
                        i += 1;
                        prev_value = false;
                    }
                }
            } else if c.is_ascii_alphabetic() || matches!(c, b'_' | b'$') || c >= 0x80 {
                let mut end = i + 1;
                while end < b.len()
                    && (b[end].is_ascii_alphanumeric()
                        || matches!(b[end], b'_' | b'$')
                        || b[end] >= 0x80)
                {
                    end += 1;
                }
                // After these keywords an expression (and so a regex) may follow.
                prev_value = !matches!(
                    &src[i..end],
                    "return"
                        | "typeof"
                        | "case"
                        | "in"
                        | "of"
                        | "new"
                        | "delete"
                        | "void"
                        | "yield"
                        | "await"
                        | "do"
                        | "else"
                        | "instanceof"
                );
                i = end;
            } else if c.is_ascii_digit() {
                let mut end = i + 1;
                while end < b.len()
                    && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'_' | b'.'))
                {
                    end += 1;
                }
                i = end;
                prev_value = true;
            } else if matches!(c, b')' | b']' | b'}') {
                i += 1;
                prev_value = true;
            } else if matches!(c, b'+' | b'-') && b.get(i + 1) == Some(&c) {
                // `x++ / 2` divides; a prefix `++` is followed by its operand either way.
                i += 2;
            } else {
                i += 1;
                prev_value = false;
            }
        }
        Self { spans }
    }

    pub(crate) fn masked(&self, key_at: usize) -> bool {
        let idx = self.spans.partition_point(|&(start, _, _)| start <= key_at);
        if idx == 0 {
            return false;
        }
        let (start, end, is_string) = self.spans[idx - 1];
        if key_at >= end {
            return false;
        }
        let quoted_key =
            is_string && start + 1 == key_at && end == key_at + EXPO_CLEARTEXT_KEY.len() + 1;
        !quoted_key
    }
}

/// The end of the regex literal opening at `b[start]`, flags included, or `None` when no
/// closing `/` sits on the line (so the slash was a division after all). Escapes and
/// character classes are read as JavaScript reads them: `/[/]/` is one literal.
fn js_regex_end(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut in_class = false;
    while j < b.len() {
        match b[j] {
            b'\n' => return None,
            b'\\' => j += 2,
            b'[' if !in_class => {
                in_class = true;
                j += 1;
                if b.get(j) == Some(&b'^') {
                    j += 1;
                }
                // A `]` right after `[` or `[^` is a literal member, not the close.
                if b.get(j) == Some(&b']') {
                    j += 1;
                }
            }
            b']' if in_class => {
                in_class = false;
                j += 1;
            }
            b'/' if !in_class => {
                let mut end = j + 1;
                while end < b.len() && b[end].is_ascii_alphabetic() {
                    end += 1;
                }
                return Some(end);
            }
            _ => j += 1,
        }
    }
    None
}

/// A rule whose match only counts inside a named block: the text from the innermost `{` before the
/// match up to the match must match `block`, and only in the files `files` names.
pub(crate) struct InBlock {
    pub id: &'static str,
    pub files: fn(&FileInfo) -> bool,
    pub block: &'static str,
}

/// Rules whose match only counts inside a named block. A Gradle build type is the case this exists
/// for: `debuggable true` under `release` ships a debuggable APK, and the same line under `debug`
/// is how a debug build is meant to look, so the line alone cannot tell them apart. The manifest
/// check is not listed, so `mobile.android-debuggable` still reports a manifest, which has no
/// block. A block that opens and closes again between the `release` line and the flag is not
/// read, so a nested block above the flag keeps it quiet rather than reporting the wrong line.
pub(crate) const IN_BLOCK: &[InBlock] = &[InBlock {
    id: "mobile.android-debuggable",
    files: gradle_build,
    block: r#"(?s)(?:\brelease\s*\(?\s*\)?|["']release["']\s*\)?)\s*\{[^{}]*$"#,
}];

#[cfg(test)]
mod tests {
    use super::{FileInfo, debug_source_set};

    #[test]
    fn debug_source_set_is_a_src_debug_directory() {
        for (rel, want) in [
            ("app/src/debug/AndroidManifest.xml", true),
            ("src/debug/res/xml/network_security_config.xml", true),
            ("App/Src/Debug/AndroidManifest.xml", true),
            ("app/src/main/AndroidManifest.xml", false),
            ("app/src/debugger/AndroidManifest.xml", false),
            ("debug/src/AndroidManifest.xml", false),
            ("src/debug", false),
        ] {
            assert_eq!(debug_source_set(&FileInfo::new(rel)), want, "{rel}");
        }
    }
}
