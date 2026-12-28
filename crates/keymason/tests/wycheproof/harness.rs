// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compare results under both library policies. Count policy refusals
//! separately so they cannot inflate the number of passing vectors.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use keymason::{Error, Library};
use serde_json::Value;

use crate::decisions::{self, Expect};
use crate::{public_key, symmetric, vectors};

const CASES_PER_JOB: usize = 16;

/// The case identifiers that one failure line lists. A longer list ends
/// with a count.
const LISTED_IDENTIFIERS: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    /// [`Library::unrestricted`], on the default provider.
    Unrestricted,
    /// [`Library::approved_only`], on the FIPS provider.
    ApprovedOnly,
}

impl Mode {
    const ALL: [Self; 2] = [Self::Unrestricted, Self::ApprovedOnly];

    fn name(self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::ApprovedOnly => "approved-only",
        }
    }

    pub(crate) fn approved_only(self) -> bool {
        self == Self::ApprovedOnly
    }

    fn library(self) -> Library {
        match self {
            Self::Unrestricted => Library::unrestricted(),
            Self::ApprovedOnly => Library::approved_only(),
        }
        .unwrap_or_else(|error| panic!("cannot open the {} library: {error}", self.name()))
    }
}

/// One test case of a vector file, in one mode.
pub(crate) struct Case<'a> {
    pub(crate) file: &'a str,
    pub(crate) mode: Mode,
    /// The test group, which holds the parameters that its cases share.
    pub(crate) group: &'a Value,
    pub(crate) test: &'a Value,
}

impl Case<'_> {
    /// Case-specific values override group defaults.
    fn field(&self, name: &str) -> Option<&Value> {
        self.test.get(name).or_else(|| self.group.get(name))
    }

    fn malformed(&self, name: &str, kind: &str) -> ! {
        panic!(
            "{}: tcId {}: the field {name} is not {kind}",
            self.file,
            self.id()
        )
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.field(name).is_some()
    }

    pub(crate) fn text(&self, name: &str) -> &str {
        self.field(name)
            .and_then(Value::as_str)
            .unwrap_or_else(|| self.malformed(name, "text"))
    }

    pub(crate) fn bytes(&self, name: &str) -> Vec<u8> {
        hex::decode(self.text(name)).unwrap_or_else(|_| self.malformed(name, "hexadecimal"))
    }

    /// Treat absent and empty hex fields as `None`.
    pub(crate) fn optional(&self, name: &str) -> Option<Vec<u8>> {
        self.has(name)
            .then(|| self.bytes(name))
            .filter(|bytes| !bytes.is_empty())
    }

    pub(crate) fn number(&self, name: &str) -> usize {
        self.field(name)
            .and_then(Value::as_u64)
            .and_then(|number| usize::try_from(number).ok())
            .unwrap_or_else(|| self.malformed(name, "a number"))
    }

    pub(crate) fn id(&self) -> u64 {
        self.test["tcId"]
            .as_u64()
            .unwrap_or_else(|| panic!("{}: a case has no tcId", self.file))
    }

    /// The expected result: `valid`, `invalid` or `acceptable`.
    pub(crate) fn result(&self) -> &str {
        self.text("result")
    }

    pub(crate) fn flags(&self) -> Vec<&str> {
        self.test["flags"]
            .as_array()
            .map(|flags| flags.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }
}

pub(crate) enum Outcome {
    /// The library accepts the input and gives the output of the file.
    Matched,
    /// The library rejects the input. The text is its error message.
    Rejected(String),
    /// The library accepts the input and gives another output. The text says
    /// which output differs.
    Wrong(String),
}

impl Outcome {
    /// The rejection that `error` reports.
    pub(crate) fn rejected(error: &Error) -> Self {
        Self::Rejected(error.message().to_string())
    }

    /// An output that differs from the output of the file.
    pub(crate) fn wrong(what: &str) -> Self {
        Self::Wrong(what.to_string())
    }

    fn describe(&self) -> String {
        match self {
            Self::Matched => "accepted with the output of the file".to_string(),
            Self::Rejected(message) => format!("rejected: {message}"),
            Self::Wrong(what) => format!("wrong: {what}"),
        }
    }
}

/// Count cases excluded by policy as `refused` so rejecting a whole parameter
/// set cannot inflate the pass count.
pub(crate) struct Rule {
    pub(crate) text: &'static str,
    /// Parts of the error messages by which the library states the rule.
    pub(crate) messages: &'static [&'static str],
}

/// The vector files of one algorithm, and how to run their cases.
pub(crate) struct Suite {
    /// The name that the decision table uses for the algorithm.
    pub(crate) name: &'static str,
    /// Whether the suite runs the file with this name.
    pub(crate) covers: fn(&str) -> bool,
    /// The rule, if any, by which the mode of a case rejects its parameters.
    pub(crate) rule: fn(&Case<'_>) -> Option<&'static Rule>,
    /// Runs one case in a library of its mode.
    pub(crate) run: fn(&Library, &Case<'_>) -> Outcome,
}

/// The [`Suite::rule`] of an algorithm without mode rules.
pub(crate) fn no_rule(_: &Case<'_>) -> Option<&'static Rule> {
    None
}

enum Verdict {
    Passed,
    UnderRule(&'static str),
    LeftOut(&'static str),
    Failed { expected: String, got: String },
}

fn judge(suite: &Suite, library: &Library, case: &Case<'_>) -> Verdict {
    if let Some(reason) = decisions::left_out(case) {
        return Verdict::LeftOut(reason);
    }
    let outcome = (suite.run)(library, case);
    if let Some(rule) = (suite.rule)(case) {
        // Invalid inputs can fail before reaching the policy check. Any
        // rejection satisfies those cases.
        return match &outcome {
            Outcome::Rejected(message)
                if case.result() == "invalid"
                    || rule.messages.iter().any(|part| message.contains(part)) =>
            {
                Verdict::UnderRule(rule.text)
            }
            _ => Verdict::Failed {
                expected: format!("rejected by rule: {}", rule.text),
                got: outcome.describe(),
            },
        };
    }
    let (expect, statement) = match case.result() {
        "valid" => (Expect::Accepts, "a valid case"),
        "invalid" => (Expect::Rejects, "an invalid case"),
        "acceptable" => match decisions::acceptable(suite.name, case) {
            Some(decision) => decision,
            None => {
                return Verdict::Failed {
                    expected: "a decision for these flags in the table".to_string(),
                    got: outcome.describe(),
                };
            }
        },
        other => panic!("{}: tcId {}: unknown result {other}", case.file, case.id()),
    };
    match (expect, &outcome) {
        (Expect::Accepts | Expect::Either, Outcome::Matched)
        | (Expect::Rejects | Expect::Either, Outcome::Rejected(_)) => Verdict::Passed,
        _ => Verdict::Failed {
            expected: format!("{} ({statement})", expect.describe()),
            got: outcome.describe(),
        },
    }
}

#[derive(Clone, Copy, Default)]
struct Tally {
    cases: usize,
    passed: usize,
    refused: usize,
    left_out: usize,
    failed: usize,
}

impl Tally {
    fn add(&mut self, other: Self) {
        self.cases += other.cases;
        self.passed += other.passed;
        self.refused += other.refused;
        self.left_out += other.left_out;
        self.failed += other.failed;
    }

    fn row(self, file: &str, mode: Mode) -> String {
        format!(
            "{file:<56} {:<13} {:>6} {:>6} {:>6} {:>7} {:>8} {:>6}",
            mode.name(),
            self.cases,
            self.passed + self.failed,
            self.passed,
            self.refused,
            self.left_out,
            self.failed
        )
    }
}

/// Group failures by cause. Keep case IDs out of the grouping key.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Failure<'a> {
    file: &'a str,
    mode: Mode,
    result: String,
    flags: String,
    expected: String,
    got: String,
}

#[derive(Default)]
struct Done<'a> {
    tally: Tally,
    failures: Vec<(Failure<'a>, u64)>,
    refused: Vec<&'static str>,
    left_out: Vec<&'static str>,
}

/// Some cases of one group, for one mode.
struct Job<'a> {
    file: &'a str,
    suite: &'a Suite,
    mode: Mode,
    group: &'a Value,
    tests: &'a [Value],
}

impl<'a> Job<'a> {
    fn run(&self, libraries: &[Library; 2]) -> Done<'a> {
        let library = &libraries[self.mode as usize];
        let mut done = Done::default();
        for test in self.tests {
            let case = Case {
                file: self.file,
                mode: self.mode,
                group: self.group,
                test,
            };
            done.tally.cases += 1;
            match judge(self.suite, library, &case) {
                Verdict::Passed => done.tally.passed += 1,
                Verdict::UnderRule(rule) => {
                    done.tally.refused += 1;
                    done.refused.push(rule);
                }
                Verdict::LeftOut(reason) => {
                    done.tally.left_out += 1;
                    done.left_out.push(reason);
                }
                Verdict::Failed { expected, got } => {
                    done.tally.failed += 1;
                    let failure = Failure {
                        file: self.file,
                        mode: self.mode,
                        result: case.result().to_string(),
                        flags: case.flags().join(", "),
                        expected,
                        got,
                    };
                    done.failures.push((failure, case.id()));
                }
            }
        }
        done
    }
}

/// Keep worker state local to each thread and preserve input order in the
/// results.
fn parallel<S, T: Sync, R: Send>(
    items: &[T],
    state: impl Fn() -> S + Sync,
    work: impl Fn(&S, &T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let mut results: Vec<(usize, R)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..threads.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    let state = state();
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            break;
                        };
                        done.push((index, work(&state, item)));
                    }
                    done
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("no worker thread panics"))
            .collect()
    });
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// The suite that runs the file `name`.
fn suite_of(name: &str) -> &'static Suite {
    let mut suites = symmetric::SUITES
        .iter()
        .chain(&public_key::SUITES)
        .filter(|suite| (suite.covers)(name));
    match (suites.next(), suites.next()) {
        (Some(suite), None) => suite,
        _ => panic!("{name}: the file needs exactly one suite"),
    }
}

/// Splits every group of `document` into jobs, one set for each mode.
fn jobs_of<'a>(name: &'a str, document: &'a Value) -> Vec<Job<'a>> {
    let suite = suite_of(name);
    let groups = document["testGroups"]
        .as_array()
        .unwrap_or_else(|| panic!("{name}: no test groups"));
    let mut jobs = Vec::new();
    let mut cases = 0;
    for group in groups {
        let tests = group["tests"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: a group has no tests"));
        cases += tests.len();
        for mode in Mode::ALL {
            jobs.extend(tests.chunks(CASES_PER_JOB).map(|tests| Job {
                file: name,
                suite,
                mode,
                group,
                tests,
            }));
        }
    }
    assert_eq!(
        document["numberOfTests"].as_u64(),
        u64::try_from(cases).ok(),
        "{name}: the case count differs from numberOfTests"
    );
    jobs
}

/// Prints one line for each way in which cases fail, and returns the number
/// of failures.
fn print_failures(failures: &BTreeMap<Failure<'_>, Vec<u64>>) -> usize {
    for (failure, identifiers) in failures {
        let listed: Vec<String> = identifiers
            .iter()
            .take(LISTED_IDENTIFIERS)
            .map(u64::to_string)
            .collect();
        let more = match identifiers.len().saturating_sub(LISTED_IDENTIFIERS) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        println!(
            "FAIL {} [{}] {} case, flags [{}]: expected {}, got {}: {} cases, tcId {}{more}",
            failure.file,
            failure.mode.name(),
            failure.result,
            failure.flags,
            failure.expected,
            failure.got,
            identifiers.len(),
            listed.join(", "),
        );
    }
    failures.values().map(Vec::len).sum()
}

/// Runs every listed vector file, prints the report, and panics when a case
/// fails.
pub(crate) fn run() {
    let started = Instant::now();
    let documents = parallel(&vectors::FILES, || (), |_, file| vectors::load(file));
    let jobs: Vec<Job<'_>> = vectors::FILES
        .iter()
        .copied()
        .zip(&documents)
        .flat_map(|(file, document)| jobs_of(file, document))
        .collect();
    // Initialize both providers on one thread before workers open their own
    // libraries.
    for mode in Mode::ALL {
        mode.library();
    }
    let results = parallel(
        &jobs,
        || Mode::ALL.map(Mode::library),
        |libraries, job| job.run(libraries),
    );

    let mut tallies: BTreeMap<(&str, Mode), Tally> = BTreeMap::new();
    let mut failures: BTreeMap<Failure<'_>, Vec<u64>> = BTreeMap::new();
    let mut refused: BTreeMap<(Mode, &str), usize> = BTreeMap::new();
    let mut left_out: BTreeMap<&str, usize> = BTreeMap::new();
    for (job, done) in jobs.iter().zip(results) {
        tallies
            .entry((job.file, job.mode))
            .or_default()
            .add(done.tally);
        for (failure, id) in done.failures {
            failures.entry(failure).or_default().push(id);
        }
        for rule in done.refused {
            *refused.entry((job.mode, rule)).or_default() += 1;
        }
        for reason in done.left_out {
            *left_out.entry(reason).or_default() += 1;
        }
    }
    println!("Wycheproof vectors in {}", vectors::FOLDER);
    println!(
        "{:<56} {:<13} {:>6} {:>6} {:>6} {:>7} {:>8} {:>6}",
        "file", "mode", "cases", "ran", "passed", "refused", "left out", "failed"
    );
    let mut totals = Mode::ALL.map(|_| Tally::default());
    for ((file, mode), tally) in &tallies {
        println!("{}", tally.row(file, *mode));
        totals[*mode as usize].add(*tally);
    }
    for mode in Mode::ALL {
        println!("{}", totals[mode as usize].row("every file", mode));
    }
    for ((mode, rule), runs) in &refused {
        println!("refused in {} mode, {runs} runs: {rule}", mode.name());
    }
    for (reason, runs) in &left_out {
        println!("left out, {runs} runs: {reason}");
    }
    println!("elapsed: {} s", started.elapsed().as_secs());
    let failed = print_failures(&failures);
    assert_eq!(failed, 0, "Wycheproof cases fail, as the lines above list");
}
