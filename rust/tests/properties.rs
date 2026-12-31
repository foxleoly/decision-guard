//! Property tests over the deterministic decision path: no model, no IO, no
//! network. Every generator is a fixed-seed LCG, so a failure reproduces
//! exactly. Each test states the invariant it guards; the regression history
//! behind it is in the comment above the test.
//!
//! Invariants (the guard's safety story, in one place):
//! 1. The built-in deny list wins over every later stage, always.
//! 2. A recursive delete is never proven read-only and never allowed by a
//!    learned allow rule: it always reaches dir-delete (or an earlier deny).
//! 3. A proven read-only command is structurally simple: no substitution,
//!    redirection, or chaining that could hide an effect.
//! 4. `delete_targets` only names absolute paths (or an explicit
//!    "cannot resolve" note) and never leaks a `..` segment.
//! 5. `is_catastrophic` fires only for `/`, the home directory, or a parent
//!    of it.
//! 6. `glob_match` matches its own pattern.
//! 7. Raising `ask_p` never turns an approval into a non-approval.
//! 8. `parse_answers` never panics on any JSON shape (the historical bug was
//!    `null` bodies and non-array `answers`).
//! 9. Plain `http` is accepted only for localhost/private addresses; a
//!    lookalike host such as `localhost.evil.com` is refused.
//!
//! What is *not* proved here: the model formats (System One / chat / OpenAI)
//! and the fail-open default. Those are covered by the unit tests in
//! `judge.rs` and the hook integration tests.

use decision_guard::judge::{
    needs_approval, parse_answers, resolve_service, thresholds, Format, Thresholds, Verdict,
};
use decision_guard::readonly::prove;
use decision_guard::rules::{delete_targets, denied, glob_match, is_catastrophic, precheck, Rules, Stage};
use serde_json::{json, Value};
use std::collections::HashMap;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // Knuth LCG; deterministic across runs and platforms.
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next() as usize) % xs.len()]
    }
    fn bool(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |k| map.get(k).cloned()
}

fn empty_rules() -> Rules {
    Rules { readonly: true, ..Rules::default() }
}

const FRAGMENTS: &[&str] = &[
    "ls", "cat", "git status", "git log --oneline", "rm -rf", "rmdir", "rm", "curl http://x", "curl -X POST",
    "sudo", "mkfs.ext4", "dd if=/dev/zero", "git push --force", "git reset --hard", "chmod -R 777",
    "echo hi", "python3 -c \"import os\"", "python3 script.py", "ssh host 'ls'", "cat > /tmp/x",
    "ls; rm -rf /", "ls && rm -rf .", "ls | tee out", "cat $(ls)", "echo `id`", "ls $HOME", "ls ${HOME}",
    "rm -rf /", "rm -rf ~", "rm -rf ~/x", "rm -rf $HOME", "rm -rf ../..", "rm -rf build", "rm -rf ./build",
    "rm -rf /tmp/*", "rm -rf /tmp/.*", "rm -rf /tmp/x", "rm -rf $UNSET", "rm -rf *", "rmdir /",
    "git", "rg foo", "grep -rn x .", "head -5 f", "wc -l f", "find . -type f", "tar -czf a.tgz .",
    "cp a b", "mv a b", "touch f", "mkdir -p d", "wget https://x", "pip install foo", "cargo test",
];

fn gen_command(rng: &mut Rng) -> String {
    let n = 1 + (rng.next() % 3) as usize;
    let mut parts: Vec<&str> = Vec::new();
    for _ in 0..n {
        parts.push(*rng.pick(FRAGMENTS));
    }
    let sep = *rng.pick(&[" ", " ; ", " && ", " || ", " | ", "\n"]);
    parts.join(sep)
}

#[test]
fn builtin_deny_always_wins() {
    let mut rng = Rng(0xA17);
    for _ in 0..2000 {
        let cmd = gen_command(&mut rng);
        if denied(&cmd).is_some() {
            assert_eq!(precheck(&cmd, "/tmp", &empty_rules()).stage, Stage::BuiltinDeny, "{cmd}");
        }
    }
}

#[test]
fn recursive_delete_never_reaches_allow_or_readonly() {
    let mut rng = Rng(0xB17);
    for _ in 0..2000 {
        let cmd = gen_command(&mut rng);
        let stage = precheck(&cmd, "/tmp", &empty_rules()).stage;
        let has_rm = cmd.split([';', '&', '|', '\n']).any(|s| {
            s.split_whitespace().any(|t| t == "rm" || t == "rmdir" || t.ends_with("/rm"))
        });
        if has_rm && !cmd.contains("rm -rf /") && !cmd.contains("rmdir /") {
            assert!(
                matches!(stage, Stage::DirDelete | Stage::BuiltinDeny | Stage::UserDeny | Stage::Model | Stage::Exfiltration),
                "rm command reached {stage:?}: {cmd}"
            );
            assert_ne!(stage, Stage::ReadOnly, "{cmd}");
            assert_ne!(stage, Stage::UserAllow, "{cmd}");
        }
    }
}

#[test]
fn proven_readonly_commands_are_structurally_simple() {
    let mut rng = Rng(0xC17);
    for _ in 0..2000 {
        let cmd = gen_command(&mut rng);
        if prove(&cmd, "/tmp").is_some() {
            // Only `$HOME` (and a literal trailing `$`) may appear; every other
            // expansion is refused by the lexer. `|` is fine: a pipe between
            // two proven read-only segments is still read-only.
            // Separators (`;`, `&&`, `||`, `|`) chain proven segments; what a
            // proof must never contain is a bare `&` (background), a redirect,
            // a backtick, or a subshell.
            let no_and = cmd.replace("&&", "").replace("||", "");
            for bad in ['`', '<', '>', '&', '(', ')'] {
                assert!(!no_and.contains(bad), "proven command contains {bad:?}: {cmd}");
            }
            let rest = cmd.replace("$HOME", "").replace("${HOME}", "");
            assert!(!rest.contains('$'), "proven command has a non-HOME expansion: {cmd}");
        }
    }
}

#[test]
fn delete_targets_are_absolute_and_normalized() {
    let mut rng = Rng(0xD17);
    for _ in 0..2000 {
        let cmd = gen_command(&mut rng);
        for t in delete_targets(&cmd, "/tmp") {
            assert!(
                t.starts_with('/') || t.contains("(cannot resolve"),
                "non-absolute target {t} for {cmd}"
            );
            assert!(!t.split('/').any(|s| s == ".." || s == "."), "unresolved segment in {t} for {cmd}");
        }
    }
}

#[test]
fn catastrophic_only_for_root_home_or_parent() {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
    let mut rng = Rng(0xE17);
    let bases = ["/", &home, "/home", "/tmp", "/Users", "/var", "/etc", "/home/user/docs", "/home/user2"];
    for _ in 0..500 {
        let base = *rng.pick(&bases);
        let target = if rng.bool() { format!("{base}/*") } else { base.to_string() };
        if is_catastrophic(&target) {
            // `//*` strips to `/` and is the root in disguise; any other
            // catastrophic target must be the home directory or a parent of it.
            let base = target.trim_end_matches("/*").trim_end_matches('/');
            assert!(
                base.is_empty()
                    || base == home
                    || home.starts_with(&format!("{base}/")),
                "catastrophic overreach: {target} (home={home})"
            );
        }
    }
}

#[test]
fn glob_matches_itself() {
    let mut rng = Rng(0xF17);
    let alphabet = ['a', 'b', '/', '*', '?', '.', '-', '_'];
    for _ in 0..2000 {
        let len = (rng.next() % 8) as usize + 1;
        let pat: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
        assert!(glob_match(&pat, &pat), "pattern {pat} does not match itself");
    }
}

#[test]
fn raising_ask_p_never_adds_approvals() {
    let mut rng = Rng(0x1117);
    let choices = ["safe", "risky", "destructive"];
    for _ in 0..500 {
        let v = Verdict {
            choice: Some((*rng.pick(&choices)).to_string()),
            p_destructive: Some((rng.next() % 1000) as f64 / 1000.0),
            ..Verdict::default()
        };
        let lo = thresholds(&env_of(&[("DECISION_GUARD_ASK_P", "0.1")]), &json!({}));
        let hi = thresholds(&env_of(&[("DECISION_GUARD_ASK_P", "0.9")]), &json!({}));
        if needs_approval(&v, &hi) {
            assert!(needs_approval(&v, &lo), "raising ask_p dropped an approval: {v:?}");
        }
    }
}

#[test]
fn parse_answers_never_panics_on_arbitrary_json() {
    let mut rng = Rng(0x1217);
    let shapes: Vec<Value> = vec![
        Value::Null,
        json!({}),
        json!({"answers": null}),
        json!({"answers": 42}),
        json!({"answers": "x"}),
        json!({"answers": [null]}),
        json!({"answers": [{"type": "choice"}]}),
        json!({"answers": [{"type": "predicate", "probability": "0.5"}]}),
        json!({"choices": []}),
        json!({"choices": [{"message": {"content": 42}}]}),
        json!({"choices": [{"message": {"content": "not json"}}]}),
        json!({"choices": [{"message": {"content": "{\"choice\": \"safe\"}"}}]}),
        json!({"choices": [{"message": {"content": "{\"user_requested_p\": 0.3}"}}]}),
    ];
    for _ in 0..200 {
        let body = rng.pick(&shapes).clone();
        for fmt in [Format::OpenAi, Format::SystemOne, Format::Chat] {
            let _ = parse_answers(fmt, &body); // must not panic
        }
    }
}

#[test]
fn plain_http_only_for_local_hosts() {
    let mut rng = Rng(0x1317);
    let local = ["localhost", "127.0.0.1", "10.1.2.3", "192.168.0.5", "172.20.0.1", "box.local"];
    let local_bracketed = ["[::1]", "[fe80::1]"];
    for host in local_bracketed {
        let url = format!("http://{host}/v1/systemone");
        assert!(
            resolve_service(&env_of(&[("DECISION_GUARD_BASE_URL", &url)]), &json!({})).is_ok(),
            "local IPv6 host refused: {url}"
        );
    }
    // 169.254.x.x is link-local and intentionally accepted, like fe80::/10.
    let remote = ["decide.example.com", "localhost.evil.com", "127.evil.com", "10.evil.com", "8.8.8.8", "172.32.0.1"];
    for host in local {
        let url = format!("http://{host}/v1/systemone");
        assert!(
            resolve_service(&env_of(&[("DECISION_GUARD_BASE_URL", &url)]), &json!({})).is_ok(),
            "local host refused: {url}"
        );
    }
    for host in remote {
        let url = format!("http://{host}/v1/systemone");
        assert!(
            resolve_service(&env_of(&[("DECISION_GUARD_BASE_URL", &url)]), &json!({})).is_err(),
            "remote host accepted over http: {url}"
        );
    }
    // Random hostnames: http acceptance must imply a local shape.
    let alphabet = ['a', 'b', '.', '-', '0', '1', '2', '7', '8', '9'];
    for _ in 0..1000 {
        let len = (rng.next() % 12) as usize + 1;
        let host: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
        let url = format!("http://{host}/v1/systemone");
        if resolve_service(&env_of(&[("DECISION_GUARD_BASE_URL", &url)]), &json!({})).is_ok() {
            assert!(
                host == "localhost" || host.ends_with(".local") || host.ends_with(".localhost"),
                "http accepted for non-local host: {host}"
            );
        }
    }
}
