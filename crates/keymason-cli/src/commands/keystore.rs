// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::path::PathBuf;

use keymason_keystore::{
    ClearSlotInfo, Credential, ExistingSlot, FileInfo, Keystore, MasterKeyPlan, SalvageProblem,
    SecondaryStatus, SlotSelector, Warning,
};

use crate::commands::store::{self, Kind, Open, Slot};
use crate::error::Failure;
use crate::output::Record;
use crate::secret;

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Mode {
    /// Create a keystore with one unlock slot.
    #[arg(long)]
    create: bool,
    /// Inspect the file without unlocking it. Treat these fields as unverified.
    #[arg(long)]
    inspect: bool,
    /// Show how each slot can unlock the keystore.
    #[arg(long)]
    list: bool,
    /// Add another way to unlock this keystore.
    #[arg(long)]
    add_slot: bool,
    /// Remove a slot by `--alias` or `--index`. An older copy still accepts
    /// the old credential. Use `--change-key` to replace the master key.
    #[arg(long)]
    remove_slot: bool,
    /// Set a new passphrase with `--new-wrapping-key` for the slot selected
    /// by `--alias` or `--index`.
    #[arg(long)]
    change_passphrase: bool,
    /// Check that a credential still works without exporting any keys.
    #[arg(long)]
    check_slot: bool,
    /// Replace the master key. List each existing slot once with
    /// `--keep-slot` or `--drop-slot`. You can also add one new slot.
    #[arg(long)]
    change_key: bool,
    /// Upgrade the keystore to the latest file format.
    #[arg(long)]
    upgrade: bool,
    /// Accept a restored copy as current. Requires `--restore`.
    #[arg(long)]
    accept_restore: bool,
    /// Recover readable records from a damaged keystore. Use `--output`
    /// to save them in a new keystore with a new unlock slot.
    #[arg(long)]
    salvage: bool,
    /// Print the audit trail.
    #[arg(long)]
    audit: bool,
    /// Move the audit trail to a new file specified by `--output`.
    #[arg(long)]
    archive_audit: bool,
}

#[derive(Clone, Copy)]
enum Opened {
    List,
    AddSlot,
    RemoveSlot,
    ChangePassphrase,
    ChangeKey,
    Upgrade,
    AcceptRestore,
    Audit,
    ArchiveAudit,
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Inspect,
    CheckSlot,
    Salvage,
    Opened(Opened),
}

impl Mode {
    fn action(&self) -> Result<Action, Failure> {
        [
            (self.create, Action::Create),
            (self.inspect, Action::Inspect),
            (self.check_slot, Action::CheckSlot),
            (self.salvage, Action::Salvage),
            (self.list, Action::Opened(Opened::List)),
            (self.add_slot, Action::Opened(Opened::AddSlot)),
            (self.remove_slot, Action::Opened(Opened::RemoveSlot)),
            (
                self.change_passphrase,
                Action::Opened(Opened::ChangePassphrase),
            ),
            (self.change_key, Action::Opened(Opened::ChangeKey)),
            (self.upgrade, Action::Opened(Opened::Upgrade)),
            (self.accept_restore, Action::Opened(Opened::AcceptRestore)),
            (self.audit, Action::Opened(Opened::Audit)),
            (self.archive_audit, Action::Opened(Opened::ArchiveAudit)),
        ]
        .into_iter()
        .find_map(|(set, action)| set.then_some(action))
        .ok_or_else(|| Failure::usage("Give one action."))
    }
}

#[derive(clap::Args)]
pub(crate) struct Options {
    #[command(flatten)]
    mode: Mode,
    #[command(flatten)]
    open: Open,
    #[command(flatten)]
    slot: Slot,
    /// Select a slot to remove or change by index.
    #[arg(long, value_name = "INDEX")]
    index: Option<u32>,
    /// Allow removal of the slot used to open this keystore.
    #[arg(long)]
    allow_self: bool,
    /// Keep a slot when changing the master key. Repeat for each slot.
    /// Use `INDEX=same` to reuse the opening credential or `INDEX=SPEC`
    /// to supply `file:PATH` or a cloud key uniform resource identifier (URI).
    /// Use `INDEX` alone to enroll a token again without its PIN.
    #[arg(long, value_name = "INDEX[=SPEC]")]
    keep_slot: Vec<String>,
    /// Drop a slot when changing the master key. Repeat for each slot.
    #[arg(long, value_name = "INDEX")]
    drop_slot: Vec<u32>,
    /// Destination for the audit archive or recovered keystore.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct Verify {
    #[command(flatten)]
    open: Open,
}

fn secondary(status: SecondaryStatus) -> &'static str {
    match status {
        SecondaryStatus::Missing => "missing",
        SecondaryStatus::Same => "same",
        SecondaryStatus::Different => "different",
        SecondaryStatus::Damaged => "damaged",
    }
}

fn paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect()
}

fn clear_slot(slot: &ClearSlotInfo) -> Record {
    Record::new()
        .number("index", u64::from(slot.index))
        .text("kind", store::slot_kind(slot.kind))
        .text_if("uri", slot.uri.as_deref())
        .text_if("token_serial", slot.token_serial.as_deref())
}

fn inspect(info: &FileInfo) -> Record {
    Record::ok("keystore-inspect")
        .flag("authenticated", false)
        .number("version", u64::from(info.version))
        .texts("requires", &info.requires)
        .hex("store_id", &info.identity.store_id)
        .hex("commitment", &info.identity.commitment)
        .number("generation", info.generation)
        .hex("head", &info.head)
        .number("size", info.size)
        .records("slots", info.slots.iter().map(clear_slot).collect())
        .flag("checksum_ok", info.checksum_ok)
        .text("secondary", secondary(info.secondary))
        .texts("temporary_files", &paths(&info.temporary_files))
}

fn storage(kind: keymason::StorageKind) -> &'static str {
    match kind {
        keymason::StorageKind::Local => "local",
        keymason::StorageKind::Network => "network",
        keymason::StorageKind::CloudSync => "cloud-sync",
        keymason::StorageKind::Unknown => "unknown",
    }
}

fn warning(warning: &Warning) -> Record {
    let named = |name| Record::new().text("warning", name);
    match warning {
        Warning::OneSlot => named("one-slot"),
        Warning::OneKind => named("one-kind"),
        Warning::AllNeedNetwork => named("all-need-network"),
        Warning::OneToken => named("one-token"),
        Warning::NoRecoveryKey => named("no-recovery-key"),
        Warning::TokenNotVerified { index } => {
            named("token-not-verified").number("index", u64::from(*index))
        }
        Warning::TokenOrphans { ids, others } => named("token-orphans")
            .texts("ids", ids)
            .number("others", *others as u64),
        Warning::Large { size } => named("large").number("size", *size),
        Warning::Permissions { repair } => named("permissions").text("repair", repair),
        Warning::Storage { kind } => named("storage").text("kind", storage(*kind)),
        Warning::TemporaryFiles { paths: files } => {
            named("temporary-files").texts("paths", &paths(files))
        }
        Warning::SecondaryStale => named("secondary-stale"),
        _ => named("other"),
    }
}

fn problem(problem: &SalvageProblem) -> Record {
    let named = |name| Record::new().text("problem", name);
    match problem {
        SalvageProblem::Checksum => named("checksum"),
        SalvageProblem::Mac => named("mac"),
        SalvageProblem::Tag => named("tag"),
        SalvageProblem::Chain => named("chain"),
        SalvageProblem::Body => named("body"),
        SalvageProblem::Entry { name, version } => named("entry")
            .text("name", name)
            .number("version", u64::from(*version)),
        _ => named("other"),
    }
}

fn selector(options: &Options) -> Result<SlotSelector<'_>, Failure> {
    match (&options.slot.alias, options.index) {
        (Some(alias), None) => Ok(SlotSelector::Alias(alias)),
        (None, Some(index)) => Ok(SlotSelector::Index(index)),
        _ => Err(Failure::usage("Select the slot with --alias or --index.")),
    }
}

fn create(options: &Options) -> Result<Record, Failure> {
    if options.open.has_credential() {
        return Err(Failure::usage(
            "--create takes the new slot options, such as --new-wrapping-key.",
        ));
    }
    let settings = options.open.settings()?;
    let open_options = options.open.options(&settings);
    let held = options.open.new_slot(&options.slot)?;
    let slot = held.slot(options.slot.new_alias()?);
    let (_, created) = Keystore::create(
        &options.open.keystore,
        &slot,
        &open_options,
        &options.open.change(),
    )?;
    Ok(store::with_created(Record::ok("keystore-create"), &created))
}

/// One `--keep-slot` value.
struct Keep<'a> {
    index: u32,
    spec: Option<&'a str>,
}

impl<'a> Keep<'a> {
    fn parse(text: &'a str) -> Result<Self, Failure> {
        let (index, spec) = match text.split_once('=') {
            Some((index, spec)) => (index, Some(spec)),
            None => (text, None),
        };
        Ok(Self {
            index: index
                .parse()
                .map_err(|_| Failure::usage("--keep-slot needs INDEX or INDEX=SPEC."))?,
            spec,
        })
    }
}

fn change_key(
    options: &Options,
    keystore: &mut Keystore<'_>,
    opening: &Credential<'_>,
) -> Result<Record, Failure> {
    let keeps = options
        .keep_slot
        .iter()
        .map(|text| Keep::parse(text.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    let slots = keystore.slots();
    let mut kept = Vec::new();
    for keep in &keeps {
        kept.push(match keep.spec {
            Some(spec) if spec != "same" => {
                let slot = slots
                    .iter()
                    .find(|slot| slot.index == keep.index)
                    .ok_or_else(|| Failure::usage("--keep-slot names no slot."))?;
                Some(options.open.read(Kind::of(slot.kind)?, Some(spec))?)
            }
            _ => None,
        });
    }
    let credentials: Vec<_> = kept
        .iter()
        .map(|held| held.as_ref().map(store::Held::credential))
        .collect();
    let mut existing = Vec::new();
    for (keep, credential) in keeps.iter().zip(&credentials) {
        existing.push(ExistingSlot::Keep {
            index: keep.index,
            credential: match keep.spec {
                Some("same") => Some(opening),
                _ => credential.as_ref(),
            },
        });
    }
    existing.extend(options.drop_slot.iter().copied().map(ExistingSlot::Drop));
    let new_held = match &options.slot.alias {
        Some(_) => Some(options.open.new_slot(&options.slot)?),
        None => None,
    };
    let new: Vec<_> = match (&new_held, &options.slot.alias) {
        (Some(held), Some(alias)) => vec![held.slot(alias)],
        _ => Vec::new(),
    };
    let created = keystore.reencrypt(
        &MasterKeyPlan {
            existing: &existing,
            new: &new,
        },
        &options.open.change(),
    )?;
    Ok(store::with_created(
        Record::ok("keystore-change-key"),
        &created,
    ))
}

fn salvage(options: &Options) -> Result<Record, Failure> {
    let settings = options.open.settings()?;
    let open_options = options.open.options(&settings);
    let held = options.open.held()?;
    let salvaged = Keystore::salvage(&options.open.keystore, &held.credential(), &open_options)?;
    let record = Record::ok("keystore-salvage")
        .hex("source_store_id", &salvaged.source_store_id)
        .number("source_generation", salvaged.source_generation)
        .records("problems", salvaged.problems.iter().map(problem).collect())
        .records(
            "keys",
            salvaged.keys().iter().map(store::key_record).collect(),
        );
    let Some(output) = &options.output else {
        return Ok(record.flag("written", false));
    };
    let new_held = options.open.new_slot(&options.slot)?;
    let new = [new_held.slot(options.slot.new_alias()?)];
    let plan = MasterKeyPlan {
        existing: &[],
        new: &new,
    };
    let (_, created) = salvaged.write_new(output, &plan, &open_options, &options.open.change())?;
    Ok(store::with_created(record.flag("written", true), &created))
}

fn opened(
    action: Opened,
    options: &Options,
    keystore: &mut Keystore<'_>,
    opening: &Credential<'_>,
) -> Result<Record, Failure> {
    let change = options.open.change();
    Ok(match action {
        Opened::List => Record::ok("keystore-list").records(
            "slots",
            keystore.slots().iter().map(store::slot_record).collect(),
        ),
        Opened::AddSlot => {
            let held = options.open.new_slot(&options.slot)?;
            let created = keystore.add_slot(&held.slot(options.slot.new_alias()?), &change)?;
            store::with_created(Record::ok("keystore-add-slot"), &created)
        }
        Opened::RemoveSlot => {
            let removed = keystore.kill_slot(selector(options)?, options.allow_self, &change)?;
            Record::ok("keystore-remove-slot").record("slot", store::slot_record(&removed))
        }
        Opened::ChangePassphrase => {
            let spec = options.slot.new_wrapping_key.as_deref();
            let new = secret::passphrase(spec, "New passphrase", true)?;
            let changed = keystore.change_password(selector(options)?, &new, &change)?;
            Record::ok("keystore-change-passphrase").record("slot", store::slot_record(&changed))
        }
        Opened::ChangeKey => change_key(options, keystore, opening)?,
        Opened::Upgrade => {
            keystore.upgrade(&change)?;
            store::with_anchor(Record::ok("keystore-upgrade"), &keystore.anchor())
        }
        Opened::AcceptRestore => {
            if !options.open.restore {
                return Err(Failure::usage("--accept-restore needs --restore."));
            }
            keystore.accept_restore(&change)?;
            store::with_anchor(Record::ok("keystore-accept-restore"), &keystore.anchor())
        }
        Opened::Audit => Record::ok("keystore-audit").value("rows", &keystore.audit()?)?,
        Opened::ArchiveAudit => {
            let output = options
                .output
                .as_deref()
                .ok_or_else(|| Failure::usage("--archive-audit needs --output."))?;
            keystore.archive_audit(output, &change)?;
            Record::ok("keystore-archive-audit").text("output", &output.display().to_string())
        }
    })
}

/// Reject an unsafe first slot before prompting for credentials or opening the
/// destination.
pub(crate) fn check_destination(options: &Options) -> Result<(), Failure> {
    if options.mode.create || (options.mode.salvage && options.output.is_some()) {
        options.slot.require_independent_unlock()?;
    }
    Ok(())
}

/// Check that a new store can be unlocked independently of command output
/// before creating it or writing recovered keys.
///
/// # Errors
/// Returns a failure when the keystore rejects the credential, the file or
/// the change.
pub(crate) fn run(options: &Options) -> Result<(), Failure> {
    check_destination(options)?;
    let record = match options.mode.action()? {
        Action::Create => create(options)?,
        Action::Inspect => inspect(&Keystore::inspect(&options.open.keystore)?),
        Action::CheckSlot => {
            let settings = options.open.settings()?;
            let held = options.open.held()?;
            let slot = Keystore::check_slot(
                &options.open.keystore,
                &held.credential(),
                &options.open.options(&settings),
            )?;
            Record::ok("keystore-check-slot").record("slot", store::slot_record(&slot))
        }
        Action::Salvage => salvage(options)?,
        Action::Opened(action) => options
            .open
            .with_store(|keystore, opening| opened(action, options, keystore, opening))?,
    };
    record.emit()
}

/// Check the keys, token objects and audit chain for inconsistencies.
///
/// # Errors
/// Returns a failure when the keystore does not open or a check fails.
pub(crate) fn verify(options: &Verify) -> Result<(), Failure> {
    let report = options
        .open
        .with_store(|keystore, _| keystore.verify().map_err(Failure::from))?;
    Record::ok("verify")
        .number("generation", report.generation)
        .number("slots", report.slots as u64)
        .number("key_versions", report.key_versions as u64)
        .number("audit_rows", report.audit_rows as u64)
        .records("warnings", report.warnings.iter().map(warning).collect())
        .emit()
}
