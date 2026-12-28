// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Count skipped OpenSSL tests even inside passing subtests.
//! `TAP::Harness` reads only the top level of the Test Anything Protocol
//! (TAP) output and misses nested skips.
//!
//! OpenSSL indents each level by four spaces. A subtest's summary follows
//! its results one level out. See `util/perl/OpenSSL/Test.pm` for Perl
//! subtests and `test/testutil/driver.c` for C tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Directive {
    Skip,
    Todo,
}

/// A skipped test, a skipped plan or a failed `TODO` test.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Outcome {
    /// Enclosing subtests in order from outermost to innermost.
    within: Vec<String>,
    directive: Directive,
    reason: String,
    /// The test number and description, or `1..0` for a plan that skips
    /// every test.
    test: String,
}

/// One entry of the reviewed list: how many tests one recipe skips, or
/// fails as `TODO`, for one reason.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(super) recipe: String,
    /// The reason each test gives.
    pub(super) reason: String,
    /// Distinguish a failing `TODO` test from a skipped test.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) todo: bool,
    /// The exact number of tests.
    pub(super) count: usize,
    /// Exact path to a skipped test or to the subtest with an empty plan.
    /// An entry without a path counts only unmatched results for that reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) within: Option<Vec<String>>,
    /// Required line endings on standard error distinguish the reviewed cause
    /// from other reasons for skipping the same test.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) expected_stderr: Vec<String>,
    /// Restrict a skip to the listed operating systems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) platforms: Option<Vec<String>>,
    /// Some ciphers require instructions available on only one architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) target: Option<String>,
    /// The builds the entry applies to, when not both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) builds: Option<Vec<String>>,
}

/// Match on directive and reason. Include the location when specified.
pub(super) type Key = (bool, String, Option<Vec<String>>);

impl Entry {
    pub(super) fn key(&self) -> Key {
        (self.todo, self.reason.clone(), self.within.clone())
    }
}

/// Everything a recipe's output reports beyond plain passes.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    planned: bool,
    outcomes: Vec<Outcome>,
    /// Failed tests without a `TODO` directive, and bail-outs.
    failures: Vec<String>,
}

/// The directive after the first unescaped `#`, the way `TAP::Parser` reads
/// one: `SKIP` or `TODO`, any case, and any word that starts with either.
fn directive(text: &str) -> (String, Option<(Directive, String)>) {
    let mut previous = ' ';
    let hash = text.char_indices().find_map(|(index, character)| {
        let found = character == '#' && previous != '\\';
        previous = character;
        found.then_some(index)
    });
    let Some(hash) = hash else {
        return (text.trim().to_owned(), None);
    };
    let label = text[..hash].trim().to_owned();
    let rest = text[hash + 1..].trim_start();
    let word = rest.split_whitespace().next().unwrap_or_default();
    let lower = word.to_ascii_lowercase();
    let kind = if lower.starts_with("skip") {
        Directive::Skip
    } else if lower.starts_with("todo") {
        Directive::Todo
    } else {
        return (label, None);
    };
    (label, Some((kind, rest[word.len()..].trim().to_owned())))
}

/// OpenSSL 3.5.9's `bioprinttest` replaces the TAP writer to avoid OpenSSL's
/// I/O layer. With the Microsoft Visual C++ (MSVC) runtime, the padding from
/// its last `printf` lands after the newline, just before Perl's summary.
/// This layout is accepted only after a check of every result of the pinned
/// program, including its unbroken run of iteration numbers.
fn windows_bioprint_summary(text: &str) -> bool {
    let mut lines = text.lines().filter(|line| !line.starts_with('#'));
    if lines.next() != Some("1..1")
        || lines.next() != Some(r"Subtest: ..\..\test\bioprinttest.exe")
        || lines.next().map(str::trim) != Some("# 1..4")
    {
        return false;
    }
    let mut iteration = 0;
    for (number, name, count) in [
        (1, "test_big", 0),
        (2, "test_fp", 7),
        (3, "test_zu", 4),
        (4, "test_j", 4),
    ] {
        if count > 0 {
            if lines
                .next()
                .is_none_or(|line| line.trim() != format!("Subtest: {name}"))
                || lines
                    .next()
                    .is_none_or(|line| line.trim() != format!("# 1..{count}"))
            {
                return false;
            }
            for index in 1..=count {
                iteration += 1;
                let expected = format!("ok {iteration} - iteration {index}");
                if !lines
                    .next()
                    .is_some_and(|line| line.split_whitespace().eq(expected.split_whitespace()))
                {
                    return false;
                }
            }
        }
        let expected = format!("ok {number} - {name}");
        if !lines
            .next()
            .is_some_and(|line| line.split_whitespace().eq(expected.split_whitespace()))
        {
            return false;
        }
    }
    lines.next() == Some("    ok 1 - running bioprinttest") && lines.next().is_none()
}

/// Reads every level of `text`.
fn read(text: &str) -> Report {
    let mut report = Report::default();
    let mut planned = None;
    let mut results = 0usize;
    // Results of blocks no summary line has claimed yet, by level.
    let mut pending: Vec<Vec<Outcome>> = Vec::new();
    let mut failed: Vec<Vec<String>> = Vec::new();
    for line in text.lines() {
        let body = line.trim_start_matches(' ');
        let indent = line.len() - body.len();
        if indent % 4 != 0 {
            continue;
        }
        let level = if line == "    ok 1 - running bioprinttest" && windows_bioprint_summary(text) {
            0
        } else {
            indent / 4
        };
        if pending.len() <= level {
            pending.resize_with(level + 1, Vec::new);
            failed.resize_with(level + 1, Vec::new);
        }
        if let Some(rest) = body.strip_prefix("1..") {
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            if digits == 0 {
                continue;
            }
            if level == 0 {
                if report.planned {
                    failed[0].push("duplicate top-level test plan".to_owned());
                }
                report.planned = true;
                planned = rest[..digits].parse::<usize>().ok();
                let suffix = rest[digits..].trim();
                if planned.is_none() || (!suffix.is_empty() && !suffix.starts_with('#')) {
                    failed[0].push("invalid top-level test plan".to_owned());
                }
            }
            if &rest[..digits] == "0" {
                let reason = match directive(&rest[digits..]).1 {
                    Some((Directive::Skip, reason)) => reason,
                    _ => String::new(),
                };
                pending[level].push(Outcome {
                    within: Vec::new(),
                    directive: Directive::Skip,
                    reason,
                    test: "1..0".to_owned(),
                });
            }
            continue;
        }
        if body.starts_with("Bail out!") {
            failed[level].push(body.to_owned());
            continue;
        }
        let (passed, rest) = if let Some(rest) = body.strip_prefix("not ok") {
            (false, rest)
        } else if let Some(rest) = body.strip_prefix("ok") {
            (true, rest)
        } else {
            continue;
        };
        if !(rest.is_empty() || rest.starts_with(' ')) {
            continue;
        }
        if level == 0 {
            results += 1;
            if let Some(number) = rest.split_whitespace().next()
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number.parse::<usize>() != Ok(results)
            {
                failed[0].push(format!("expected result {results}, found {number}"));
            }
        }
        let (label, directive) = directive(rest);
        // This line summarizes the nested block.
        let mut claimed: Vec<Outcome> = pending.drain(level + 1..).flatten().collect();
        let claimed_failures: Vec<String> = failed.drain(level + 1..).flatten().collect();
        for outcome in &mut claimed {
            outcome.within.insert(0, label.clone());
        }
        pending[level].extend(claimed);
        failed[level].extend(
            claimed_failures
                .into_iter()
                .map(|failure| format!("{label} > {failure}")),
        );
        match (passed, directive) {
            (true, Some((Directive::Skip, reason))) => pending[level].push(Outcome {
                within: Vec::new(),
                directive: Directive::Skip,
                reason,
                test: label,
            }),
            (true, _) => {}
            (false, Some((Directive::Todo, reason))) => pending[level].push(Outcome {
                within: Vec::new(),
                directive: Directive::Todo,
                reason,
                test: label,
            }),
            (false, _) => failed[level].push(format!("not ok {label}")),
        }
    }
    report.outcomes = pending.into_iter().flatten().collect();
    report.failures = failed.into_iter().flatten().collect();
    if let Some(count) = planned
        && results != count
    {
        report
            .failures
            .push(format!("planned {count} results, received {results}"));
    }
    report
}

/// Where `outcome` is in the output, for an error message.
fn place(outcome: &Outcome) -> String {
    outcome
        .within
        .iter()
        .map(String::as_str)
        .chain(Some(outcome.test.as_str()))
        .collect::<Vec<_>>()
        .join(" > ")
}

/// Describes one key for an error message.
fn describe(key: &Key) -> String {
    let (todo, reason, within) = key;
    let kind = if *todo { "todo" } else { "skip" };
    match within {
        Some(within) => format!("{kind} {reason:?} within {}", within.join(" > ")),
        None => format!("{kind} {reason:?}"),
    }
}

/// Count each outcome once. Prefer an exact location and reason match, then
/// fall back to the entry for that reason without a location. Retain the first
/// matching location for diagnostics.
fn tally<'a>(outcomes: &'a [Outcome], expected: &[Entry]) -> BTreeMap<Key, (usize, &'a Outcome)> {
    let mut counts: BTreeMap<Key, (usize, &Outcome)> = BTreeMap::new();
    for outcome in outcomes {
        let todo = outcome.directive == Directive::Todo;
        let mut path = outcome.within.clone();
        if outcome.test != "1..0" {
            path.push(outcome.test.clone());
        }
        let placed = expected.iter().any(|entry| {
            entry.todo == todo
                && entry.reason == outcome.reason
                && entry.within.as_ref() == Some(&path)
        });
        let key = (todo, outcome.reason.clone(), placed.then_some(path));
        counts.entry(key).or_insert((0, outcome)).0 += 1;
    }
    counts
}

/// Report skips and failed `TODO` cases in the reviewed list's format using
/// the same counting rules as `check_recipe`.
pub(crate) fn observed(recipe: &str, output: &str, expected: &[Entry]) -> Vec<Entry> {
    tally(&read(output).outcomes, expected)
        .into_iter()
        .map(|((todo, reason, within), (count, _))| Entry {
            recipe: recipe.to_owned(),
            reason,
            todo,
            count,
            within,
            expected_stderr: Vec::new(),
            platforms: None,
            target: None,
            builds: None,
        })
        .collect()
}

/// Checks a recipe that exited with success. It passes only when all of
/// these hold:
///
/// - The top level printed a test plan.
/// - No test failed.
/// - `errors`, the recipe's standard error, has every expected line of
///   `expected`.
/// - For each reason, and each place where an entry has one, the number of
///   skips and failed `TODO` tests equals the number in `expected`.
pub(crate) fn check_recipe(output: &str, errors: &str, expected: &[Entry]) -> Result<(), String> {
    let report = read(output);
    if !report.planned {
        return Err("printed no test plan".to_owned());
    }
    if !report.failures.is_empty() {
        return Err(format!("failed: {}", report.failures.join("; ")));
    }
    for line in expected.iter().flat_map(|entry| &entry.expected_stderr) {
        if !errors.lines().any(|error| error.trim_end().ends_with(line)) {
            return Err(format!(
                "the expected standard error line of a listed skip is missing: {line}"
            ));
        }
    }
    let found = tally(&report.outcomes, expected);
    let mut lines = Vec::new();
    for (key, (count, first)) in &found {
        match expected.iter().find(|entry| entry.key() == *key) {
            None => lines.push(format!(
                "unlisted: {count} x {}, first at {}",
                describe(key),
                place(first)
            )),
            Some(entry) if entry.count != *count => lines.push(format!(
                "listed {} x, seen {count} x: {}",
                entry.count,
                describe(key)
            )),
            Some(_) => {}
        }
    }
    for entry in expected {
        if !found.contains_key(&entry.key()) {
            lines.push(format!(
                "listed {} x, not seen: {}",
                entry.count,
                describe(&entry.key())
            ));
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    let shown = lines.len().min(20);
    let more = lines.len() - shown;
    let mut message = lines[..shown].join("; ");
    if more > 0 {
        message.push_str(&format!("; and {more} more"));
    }
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::{Entry, check_recipe, observed, place, read};

    fn entries(json: &str) -> Vec<Entry> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn bioprint_padding_is_accepted_only_after_the_complete_windows_run() {
        let mut log = String::from(
            "1..1\r\nSubtest: ..\\..\\test\\bioprinttest.exe\r\n    # 1..4\r\n    ok     1 - test_big    \r\n",
        );
        let mut iteration = 0;
        for (number, name, count) in [(2, "fp", 7), (3, "zu", 4), (4, "j", 4)] {
            log.push_str(&format!(
                "    Subtest: test_{name}\r\n        # 1..{count}\r\n"
            ));
            for index in 1..=count {
                iteration += 1;
                log.push_str(&format!(
                    "        ok         {iteration} - iteration {index}        \r\n"
                ));
            }
            log.push_str(&format!("        ok     {number} - test_{name}    \r\n"));
        }
        log.push_str("    ok 1 - running bioprinttest\r\n");
        check_recipe(&log, "", &[]).unwrap();
        assert!(
            check_recipe(
                &log.replace("15 - iteration 4", "14 - iteration 4"),
                "",
                &[]
            )
            .is_err()
        );
        assert!(check_recipe(&log.replace("ok     4", "not ok     4"), "", &[]).is_err());
        assert!(check_recipe("1..1\n    ok 1 - running bioprinttest\n", "", &[]).is_err());
    }

    #[test]
    fn incomplete_duplicate_and_out_of_order_results_fail() {
        for output in [
            "1..2\nok 1\n",
            "ok 1\nok 2\n1..1\n",
            "1..2\nok 1\nok 1\n",
            "1..1\nok 1\n1..1\n",
            "1..1bad\nok 1\n",
            "1..1\n    ok 1\n",
        ] {
            assert!(check_recipe(output, "", &[]).is_err(), "{output:?}");
        }
        check_recipe("ok - first\nok 2\n1..2\n", "", &[]).unwrap();
    }

    #[test]
    fn an_unexpected_skip_fails_the_recipe() {
        assert!(check_recipe("1..0 # SKIP Not on this host\n", "", &[]).is_err());
        let text = "ok 1 - first\nok 2 # skip Not here\n1..2\n";
        assert!(check_recipe(text, "", &[]).is_err());
        assert!(check_recipe("ok 1\n", "", &[]).is_err(), "no plan");
    }

    const DSA: &str = r#"[{"recipe": "r", "reason": "DSA is disabled", "count": 2}]"#;
    const TWO_DSA: &str = "ok 1 # skip DSA is disabled\nok 2 # skip DSA is disabled\n1..2\n";

    #[test]
    fn a_skip_with_an_unlisted_reason_fails() {
        let listed = entries(DSA);
        check_recipe(TWO_DSA, "", &listed).unwrap();
        let text = "ok 1 # skip DSA is disabled\nok 2 # skip DSA is disabled\n\
                    ok 3 - quic # skip QUIC is disabled\n1..3\n";
        let error = check_recipe(text, "", &listed).unwrap_err();
        assert!(
            error.contains(r#"unlisted: 1 x skip "QUIC is disabled", first at 3 - quic"#),
            "{error}"
        );
    }

    #[test]
    fn a_listed_count_that_differs_fails() {
        let listed = entries(DSA);
        let other_tests = "ok 1\nok 2 # skip DSA is disabled\nok 3 # skip DSA is disabled\n1..3\n";
        check_recipe(other_tests, "", &listed).unwrap();
        let fewer = "ok 1 # skip DSA is disabled\nok 2\n1..2\n";
        let error = check_recipe(fewer, "", &listed).unwrap_err();
        assert!(
            error.contains(r#"listed 2 x, seen 1 x: skip "DSA is disabled""#),
            "{error}"
        );
        let more = "ok 1 # skip DSA is disabled\nok 2 # skip DSA is disabled\n\
                    ok 3 # skip DSA is disabled\n1..3\n";
        let error = check_recipe(more, "", &listed).unwrap_err();
        assert!(
            error.contains(r#"listed 2 x, seen 3 x: skip "DSA is disabled""#),
            "{error}"
        );
    }

    #[test]
    fn a_listed_skip_that_does_not_occur_fails() {
        let listed = entries(
            r#"[{"recipe": "r", "reason": "DSA is disabled", "count": 2},
                {"recipe": "r", "reason": "QUIC is disabled", "count": 1}]"#,
        );
        let both = "ok 1 # skip DSA is disabled\nok 2 # skip DSA is disabled\n\
                    ok 3 # skip QUIC is disabled\n1..3\n";
        check_recipe(both, "", &listed).unwrap();
        let error = check_recipe(TWO_DSA, "", &listed).unwrap_err();
        assert!(
            error.contains(r#"listed 1 x, not seen: skip "QUIC is disabled""#),
            "{error}"
        );
    }

    #[test]
    fn a_changed_reason_fails() {
        let listed = entries(DSA);
        check_recipe(TWO_DSA, "", &listed).unwrap();
        let text = "ok 1 # skip DSA is off\nok 2 # skip DSA is off\n1..2\n";
        let error = check_recipe(text, "", &listed).unwrap_err();
        assert!(
            error.contains(r#"unlisted: 2 x skip "DSA is off""#),
            "{error}"
        );
        assert!(
            error.contains(r#"listed 2 x, not seen: skip "DSA is disabled""#),
            "{error}"
        );
    }

    #[test]
    fn a_nested_skip_fails_unless_listed() {
        let text =
            "    1..2\n    ok 1 - first\n    ok 2 - second # skipped\nok 1 - running x\n1..1\n";
        assert!(check_recipe(text, "", &[]).is_err());
        let listed = entries(r#"[{"recipe": "x", "reason": "", "count": 1}]"#);
        check_recipe(text, "", &listed).unwrap();
        assert_eq!(observed("x", text, &listed), listed);
    }

    #[test]
    fn an_entry_with_a_place_counts_only_that_place() {
        let text = concat!(
            "    1..0 # skip no locale\nok 1 - running c\n",
            "    1..0 # skip no locale\nok 2 - running tr\n1..2\n",
        );
        let listed = entries(
            r#"[{"recipe": "x", "reason": "no locale", "count": 1},
                {"recipe": "x", "reason": "no locale", "count": 1, "within": ["1 - running c"]}]"#,
        );
        check_recipe(text, "", &listed).unwrap();
        assert_eq!(observed("x", text, &listed), listed);
        let placed = entries(
            r#"[{"recipe": "x", "reason": "no locale", "count": 2, "within": ["1 - running c"]}]"#,
        );
        assert!(check_recipe(text, "", &placed).is_err());
    }

    #[test]
    fn a_failed_todo_fails_unless_listed() {
        let top = "not ok 1 - first # TODO not done\n1..1\n";
        assert!(check_recipe(top, "", &[]).is_err());
        let listed =
            entries(r#"[{"recipe": "x", "reason": "not done", "todo": true, "count": 1}]"#);
        assert!(check_recipe(top, "", &listed).is_ok());
        assert_eq!(observed("x", top, &listed), listed);
        let skip = entries(r#"[{"recipe": "x", "reason": "not done", "count": 1}]"#);
        assert!(check_recipe(top, "", &skip).is_err());
        let nested = "    not ok 1 - inner\n    1..1\nok 1 - outer\n1..1\n";
        assert!(check_recipe(nested, "", &[]).is_err());
        assert!(check_recipe("ok 1 # TODO passes early\n1..1\n", "", &[]).is_ok());
    }

    #[test]
    fn a_listed_skip_needs_its_evidence() {
        let listed = entries(
            r#"[{"recipe": "r", "reason": "failed rehash initialisation", "count": 1, "expected_stderr": ["openssl rehash rehash => 1"]}]"#,
        );
        let text = "ok 1\nok 2\nok 3\nok 4 # skip failed rehash initialisation\n1..4\n";
        assert!(check_recipe(text, "perl wrap.pl openssl rehash rehash => 1\r\n", &listed).is_ok());
        assert!(check_recipe(text, "", &listed).is_err());
    }

    #[test]
    fn names_nested_results_by_their_summary_lines() {
        let text = "\
# Subtest: Test configuration 19.cnf
    1..2
    ok 1 # skip Skipping generated source test
        # Subtest: ssl_test
        1..1
            # Subtest: test_handshake
            1..0
        ok 1 - test_handshake # skipped
    ok 2 - running ssl_test
ok 1 - Test configuration 19.cnf
    1..0 # Skipped: rdcpu_sanitytest
ok 2 - running rdcpu_sanitytest
ok 3 - a \\# b
1..3
";
        let mut found: Vec<String> = read(text)
            .outcomes
            .iter()
            .map(|outcome| format!("{} # {}", place(outcome), outcome.reason))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                "1 - Test configuration 19.cnf > 1 # Skipping generated source test",
                "1 - Test configuration 19.cnf > 2 - running ssl_test > 1 - test_handshake # ",
                "1 - Test configuration 19.cnf > 2 - running ssl_test > 1 - test_handshake > 1..0 # ",
                "2 - running rdcpu_sanitytest > 1..0 # rdcpu_sanitytest",
            ]
        );
    }
}
