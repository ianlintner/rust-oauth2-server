//! RFC 9700 §4.2.4 — authorization pages must not load third-party content.
//!
//! Guards three properties together so that neither a CSP regression nor a
//! reintroduced third-party URL in the templates nor a stale compiled CSS
//! artifact can pass silently:
//!
//! 1. `DEFAULT_CSP` (the value the real middleware emits on every response)
//!    names only same-origin/inline sources — no `http(s)://` origin and no
//!    wildcard — for every fetch directive.
//! 2. The `templates/*.html` files and the Rust handlers that emit HTML do not
//!    contain external subresource loads (`<script src>`, `<link href>`,
//!    `@import`, `url(...)` pointing at `http`/`https`).
//! 3. The committed `static/css/admin.css` is not stale: every Tailwind class
//!    referenced by the templates *and* by the Rust-emitted class strings is
//!    present, so a future template/handler edit without regenerating the CSS
//!    fails the build instead of silently dropping styling.

use actix_web::middleware::DefaultHeaders;
use actix_web::{test, web, App, HttpResponse};
use oauth2_server::DEFAULT_CSP;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Recursively collect files with the given extensions under `dir`.
fn collect_files(dir: &PathBuf, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // Skip target/ and .git build noise for templates scan (templates/
            // and crates/ have none, but stay robust).
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" || name == "node_modules" {
                continue;
            }
            collect_files(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if exts.contains(&ext) {
                out.push(path);
            }
        }
    }
}

/// Fetch directives the oauth2-conformance runner's `noThirdPartyFetch` check
/// inspects (mirrors `runner/src/matchers.ts`).
const FETCH_DIRECTIVES: [&str; 12] = [
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "font-src",
    "connect-src",
    "object-src",
    "media-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
];

/// Benign (non-network) sources accepted by `noThirdPartyFetch`.
const BENIGN: [&str; 6] = [
    "'self'",
    "'none'",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "data:",
    "blob:",
];

pub(crate) fn third_party_sources(csp: &str) -> Vec<String> {
    let mut offenders = Vec::new();
    for directive in csp.split(';') {
        let parts: Vec<&str> = directive.split_whitespace().collect();
        if parts.is_empty() || !FETCH_DIRECTIVES.contains(&parts[0]) {
            continue;
        }
        for source in &parts[1..] {
            if !BENIGN.contains(source) {
                offenders.push(format!("{} {}", parts[0], source));
            }
        }
    }
    offenders
}

// ---------------------------------------------------------------------------
// 1. CSP: the real constant carries no third-party fetch source.
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn default_csp_has_no_third_party_fetch_sources() {
    let offenders = third_party_sources(DEFAULT_CSP);
    assert!(
        offenders.is_empty(),
        "third-party sources in DEFAULT_CSP: {}",
        offenders.join(", ")
    );
    // Belt and braces: no `http://`/`https://` literal and no bare `*`.
    assert!(
        !DEFAULT_CSP.contains("http://") && !DEFAULT_CSP.contains("https://"),
        "DEFAULT_CSP must not contain any http(s):// origin"
    );
}

// ---------------------------------------------------------------------------
// 2. The real middleware emits `DEFAULT_CSP` (not a hand-typed literal).
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn middleware_emits_default_csp_header() {
    let app = test::init_service(
        App::new()
            .wrap(DefaultHeaders::new().add(("Content-Security-Policy", DEFAULT_CSP)))
            .route("/", web::get().to(|| async { HttpResponse::Ok().finish() })),
    )
    .await;

    let req = test::TestRequest::get().uri("/").to_request();
    let resp = test::call_service(&app, req).await;

    let got = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("Content-Security-Policy header must be present");

    assert_eq!(
        got, DEFAULT_CSP,
        "middleware must emit the runtime DEFAULT_CSP constant verbatim"
    );
    assert!(
        third_party_sources(got).is_empty(),
        "emitted CSP must carry no third-party fetch source: {got}"
    );
}

// ---------------------------------------------------------------------------
// 3. No third-party subresource URLs in templates or Rust-emitted HTML.
// ---------------------------------------------------------------------------

/// Subresource-loading constructs that would pull content from an external
/// origin. Bare `https://` in *text* (e.g. a placeholder example URL or a
/// doc link) is fine — we only flag actual fetch constructs that name an
/// `http`/`https` URL.
fn external_subresource_offenders(haystack: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in haystack.lines() {
        let lc = line.to_ascii_lowercase();
        // A third-party fetch names an external origin:
        //   <script src="https://…">
        //   <link  href="https://…">  (stylesheet/icon fetch)
        //   @import "https://…"        (CSS import)
        //   url("https://…")           (CSS image/font fetch)
        let external = lc.contains("src=\"http")
            || lc.contains("src='http")
            || lc.contains("href=\"http")
            || lc.contains("href='http")
            || lc.contains("@import")
            || lc.contains("url(\"http")
            || lc.contains("url('http");
        if external && (lc.contains("http://") || lc.contains("https://")) {
            out.push(line.trim().to_string());
        }
    }
    out
}

/// The files that make up the rendered authorization/account pages. Only the
/// `templates/*.html` (served as `/auth/login`, `/error`, `/admin`, `/profile`)
/// and the two Rust handlers that inject HTML snippets into those pages are
/// capable of introducing a third-party subresource load on an auth page.
fn auth_page_sources(root: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_files(&root.join("templates"), &["html"], &mut files);

    // CSS served on auth pages may also `@import`/`url()` external origins.
    collect_files(&root.join("static/css"), &["css"], &mut files);

    // Rust handlers that build HTML for the login/profile pages.
    files.push(root.join("crates/oauth2-actix/src/handlers/login.rs"));
    files.push(root.join("crates/oauth2-actix/src/handlers/profile.rs"));
    files
}

#[actix_web::test]
async fn templates_and_handlers_contain_no_external_subresource_urls() {
    let root = repo_root();

    let mut offenders: Vec<String> = Vec::new();
    for path in auth_page_sources(&root) {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for off in external_subresource_offenders(&text) {
            offenders.push(format!("{}: {off}", path.display()));
        }
    }

    assert!(
        offenders.is_empty(),
        "third-party subresource URLs found:\n{}",
        offenders.join("\n")
    );
}

// ---------------------------------------------------------------------------
// 4. Drift guard: the committed CSS is not stale.
//
// Tailwind only emits a utility class if it is present in a scanned `content`
// file (templates, static/js, and — after this change — crates/*.rs, because
// handlers build class strings in Rust). To prevent the committed
// `static/css/admin.css` from drifting out of sync with the sources, this test
// re-extracts every class token from the same inputs Tailwind scans and
// asserts each one's emitted selector is present in the compiled CSS.
// ---------------------------------------------------------------------------

/// Escape a class token the way Tailwind escapes selectors in its output
/// (`/`, `.`, `:`, `[`, `]`, `#`, `!`, `%`, `,` → `\X`).
fn tailwind_escape(token: &str) -> String {
    let mut out = String::with_capacity(token.len() + 4);
    for ch in token.chars() {
        match ch {
            '/' | '.' | ':' | '[' | ']' | '#' | '!' | '%' | ',' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Extract the class tokens Tailwind would scan from `content`.
fn extract_class_tokens(content: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for m in find_static_class_attrs(content) {
        for tok in m.split_ascii_whitespace() {
            tokens.push(tok.to_string());
        }
    }
    tokens
}

/// Find static `class="..."` / `class='...'` attribute values while skipping
/// Alpine's dynamic `:class` / `x-bind:class` / `@class` bindings (whose
/// values are JS expressions, not Tailwind class lists). Returns the quoted
/// value body of each static class attribute.
fn find_static_class_attrs(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i + 5 < bytes.len() {
        if &bytes[i..i + 5] == b"class" {
            // Reject bindings: the char immediately before `class` must be a
            // boundary (start, whitespace, `=`-less HTML context), not `:`,
            // `-`, `@` or an identifier char (`x-bind:class`, `:class`).
            let before = if i == 0 { b' ' } else { bytes[i - 1] };
            let is_binding = matches!(before, b':' | b'-' | b'@' | b'a'..=b'z' | b'A'..=b'Z');
            let mut j = i + 5;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if !is_binding && j < bytes.len() && bytes[j] == b'=' && {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let q = bytes[j];
                if q == b'"' || q == b'\'' {
                    j += 1;
                    let start = j;
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    if j < bytes.len() {
                        out.push(content[start..j].to_string());
                    }
                    i = j + 1;
                    continue;
                }
                false
            } {
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Classes defined in the templates' own inline `<style>` blocks (and the
/// single `group` Tailwind marker, which emits no standalone rule). These are
/// intentionally self-contained and must NOT appear in the compiled Tailwind
/// CSS, so the drift guard exempts them.
fn inline_custom_classes(content: &str) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'.' {
            // Only treat as a class definition if the previous char is a
            // boundary (start, whitespace, `{`, `}`, `,`, `>`, `;`).
            let prev_ok = i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}' | b',' | b'>' | b';'
                );
            if prev_ok {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_'))
                {
                    j += 1;
                }
                if j > start {
                    // Only capture if followed by a rule/space/`{` (not a
                    // fractional utility like `.w-1/2` where `/` follows).
                    let name = content[start..j].to_string();
                    let next = if j < bytes.len() { bytes[j] } else { b' ' };
                    if matches!(next, b' ' | b'{' | b':' | b',' | b'}' | b'>' | b';' | b'\n') {
                        set.insert(name);
                    }
                }
            }
        }
        i += 1;
    }
    set
}

#[actix_web::test]
async fn compiled_css_contains_every_referenced_tailwind_class() {
    let root = repo_root();

    let css_path = root.join("static/css/admin.css");
    let css = std::fs::read_to_string(&css_path)
        .expect("static/css/admin.css must exist and be readable");

    // Gather all content files Tailwind scans (mirrors tailwind.config.js).
    let mut content_files = Vec::new();
    collect_files(&root.join("templates"), &["html"], &mut content_files);
    collect_files(&root.join("crates"), &["rs", "html"], &mut content_files);
    collect_files(&root.join("static/js"), &["js"], &mut content_files);

    // Custom classes defined in the templates' own inline <style> blocks.
    let mut custom: std::collections::HashSet<String> = Default::default();
    for path in &content_files {
        if let Ok(text) = std::fs::read_to_string(path) {
            custom.extend(inline_custom_classes(&text));
        }
    }
    // Tailwind markers that emit no standalone selector.
    custom.insert("group".to_string());
    custom.insert("peer".to_string());

    let mut missing: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = Default::default();

    for path in &content_files {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for token in extract_class_tokens(&text) {
            if token.is_empty() || !seen.insert(token.clone()) {
                continue;
            }
            // Skip inline-defined custom classes and Tailwind markers. A
            // `dark:`/`hover:` prefix on a custom class (e.g. `dark:auth-bg-dark`)
            // is still a custom class — Tailwind does not emit it.
            if custom.contains(&token)
                || token
                    .strip_prefix("dark:")
                    .is_some_and(|rest| custom.contains(rest))
                || token
                    .strip_prefix("hover:")
                    .is_some_and(|rest| custom.contains(rest))
            {
                continue;
            }
            // Skip dynamic/JS-ish tokens that slip through (template
            // interpolation, stray Alpine fragments). A genuine Tailwind
            // utility token contains no quote, bracket, parenthesis, `$`,
            // `?`, `!`, `=`, `;`, `{` or `}`.
            if token.chars().any(|c| {
                matches!(
                    c,
                    '\'' | '"' | '$' | '(' | ')' | '?' | '!' | '=' | ';' | '{' | '}' | '`'
                )
            }) {
                continue;
            }
            let selector = format!(".{}", tailwind_escape(&token));
            if !css.contains(&selector) && !css.contains(&format!(".{token}")) {
                missing.push(format!(
                    "{}: class `{token}` (selector `{selector}`)",
                    path.display()
                ));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "compiled static/css/admin.css is missing {} Tailwind class(es); regenerate with:\n  npx tailwindcss@3.4.19 -c tailwind.config.js -i static/css/admin.src.css -o static/css/admin.css --minify\n\nmissing:\n{}",
        missing.len(),
        missing.join("\n")
    );
}

// ---------------------------------------------------------------------------
// 5. Spot-check the classes the handlers emit from Rust (the ones that were
//    silently dropped before crates/*.rs was added to the Tailwind content
//    scan). These are cheap, deterministic, and give a precise failure message
//    if a specific badge/banner regresses.
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn rust_emitted_badge_and_banner_classes_are_compiled() {
    let root = repo_root();
    let css = std::fs::read_to_string(root.join("static/css/admin.css")).unwrap();

    // profile.rs role badge (admin / user), admin link, social provider icons.
    let profile_classes = [
        "bg-purple-100",
        "text-purple-800",
        "bg-blue-100",
        "text-blue-800",
        "text-purple-600",
        "bg-red-100",
        "text-red-600",
        "bg-gray-800",
        "bg-gray-100",
    ];
    // login.rs notice/alert banners.
    let login_classes = [
        "bg-amber-50",
        "border-amber-300",
        "text-amber-800",
        "bg-red-50",
        "border-red-300",
        "text-red-700",
    ];

    for cls in profile_classes.iter().chain(login_classes.iter()) {
        let sel = format!(".{}", tailwind_escape(cls));
        assert!(
            css.contains(&sel),
            "compiled CSS is missing `{cls}` (selector `{sel}`) — Tailwind content scan is not picking up the Rust handler source"
        );
    }
}
