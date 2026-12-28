// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Each audit entry uses the OpenTelemetry Protocol (OTLP) JSON encoding
//! of a `LogRecord`. The audit chain depends on stable bytes. Keep fields
//! sorted by name and attribute lists sorted by key.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::attributes::{
    Archive, Audit, Chain, Change, Format, Key, Keystore, Problem, Restore, Slot, Source, Store,
};
use crate::format::MAX_INTEGER;
use crate::{AuditAttributes, AuditRow};

pub(crate) const SEVERITY_NUMBER_INFO: i32 = 9;
pub(crate) const SEVERITY_TEXT_INFO: &str = "INFO";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LogRecord {
    attributes: Vec<KeyValue>,
    event_name: String,
    severity_number: i32,
    severity_text: String,
    time_unix_nano: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyValue {
    key: String,
    value: AnyValue,
}

#[derive(Serialize, Deserialize)]
enum AnyValue {
    /// A 64-bit integer, as a decimal string.
    #[serde(rename = "intValue")]
    Int(String),
    #[serde(rename = "kvlistValue")]
    List(KeyValueList),
    #[serde(rename = "stringValue")]
    String(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyValueList {
    values: Vec<KeyValue>,
}

/// Builds one attribute list, the keys in sorted order.
#[derive(Default)]
struct Writer(Vec<KeyValue>);

impl Writer {
    fn value(&mut self, key: &str, value: AnyValue) {
        self.0.push(KeyValue {
            key: key.to_owned(),
            value,
        });
    }

    fn string(&mut self, key: &str, value: Option<&String>) {
        if let Some(value) = value {
            self.value(key, AnyValue::String(value.clone()));
        }
    }

    fn int(&mut self, key: &str, value: Option<u64>) {
        if let Some(value) = value {
            self.value(key, AnyValue::Int(value.to_string()));
        }
    }

    /// Adds `list` as a `kvlistValue`, unless it is empty.
    fn list(&mut self, key: &str, list: Self) {
        if !list.0.is_empty() {
            self.value(key, AnyValue::List(KeyValueList { values: list.0 }));
        }
    }
}

/// Remove each recognized key once. [`Reader::finish`] rejects any duplicates
/// or unknown keys left over.
struct Reader(Vec<KeyValue>);

impl Reader {
    fn take(&mut self, key: &str) -> Option<AnyValue> {
        let position = self.0.iter().position(|pair| pair.key == key)?;
        Some(self.0.remove(position).value)
    }

    fn string(&mut self, key: &str) -> Result<Option<String>, String> {
        match self.take(key) {
            None => Ok(None),
            Some(AnyValue::String(text)) => Ok(Some(text)),
            Some(_) => Err(format!("{key} is not a stringValue")),
        }
    }

    fn int<T: TryFrom<u64>>(&mut self, key: &str) -> Result<Option<T>, String> {
        let Some(value) = self.take(key) else {
            return Ok(None);
        };
        let AnyValue::Int(text) = value else {
            return Err(format!("{key} is not an intValue"));
        };
        decimal(&text)
            .filter(|number| *number <= MAX_INTEGER)
            .and_then(|number| T::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| format!("{key} is out of range"))
    }

    fn list(&mut self, key: &str) -> Result<Self, String> {
        match self.take(key) {
            None => Ok(Self(Vec::new())),
            Some(AnyValue::List(list)) => Ok(Self(list.values)),
            Some(_) => Err(format!("{key} is not a kvlistValue")),
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.0.first() {
            None => Ok(()),
            Some(pair) => Err(format!("unknown or repeated attribute {}", pair.key)),
        }
    }
}

/// A decimal integer without a sign or leading zero.
fn decimal(text: &str) -> Option<u64> {
    text.parse::<u64>()
        .ok()
        .filter(|number| number.to_string() == text)
}

fn required<T>(value: Option<T>, key: &str) -> Result<T, String> {
    value.ok_or_else(|| format!("{key} is missing"))
}

fn write_keystore(keystore: &Keystore) -> Writer {
    let Keystore {
        archive,
        audit,
        chain,
        change,
        format,
        key,
        problem,
        restore,
        slot,
        source,
        store,
    } = keystore;
    let mut writer = Writer::default();
    let mut group = Writer::default();
    group.int("rows", archive.rows);
    group.string("sha384", archive.sha384.as_ref());
    writer.list("archive", group);
    let mut group = Writer::default();
    group.int("key_number", audit.key_number.map(u64::from));
    group.string("last_record_mac", audit.last_record_mac.as_ref());
    writer.list("audit", group);
    let mut group = Writer::default();
    group.int("key_number", Some(u64::from(chain.key_number)));
    group.string("previous_mac", Some(&chain.previous_mac));
    group.string("record_mac", chain.record_mac.as_ref());
    group.int("sequence", Some(chain.sequence));
    writer.list("chain", group);
    let mut group = Writer::default();
    group.string("reason", change.reason.as_ref());
    writer.list("change", group);
    let mut group = Writer::default();
    group.int("version", format.version.map(u64::from));
    writer.list("format", group);
    let mut group = Writer::default();
    group.string("kind", key.kind.as_ref());
    group.string("name", key.name.as_ref());
    group.string("state", key.state.as_ref());
    group.int("version", key.version.map(u64::from));
    group.string("version_id", key.version_id.as_ref());
    writer.list("key", group);
    let mut group = Writer::default();
    group.string("kind", problem.kind.as_ref());
    writer.list("problem", group);
    let mut group = Writer::default();
    group.string("previous_head", restore.previous_head.as_ref());
    writer.list("restore", group);
    let mut group = Writer::default();
    group.string("alias", slot.alias.as_ref());
    group.int("index", slot.index.map(u64::from));
    group.string("kind", slot.kind.as_ref());
    writer.list("slot", group);
    let mut group = Writer::default();
    group.string("audit_head", source.audit_head.as_ref());
    group.string("commitment", source.commitment.as_ref());
    group.int("generation", source.generation);
    group.string("store_id", source.store_id.as_ref());
    writer.list("source", group);
    let mut group = Writer::default();
    group.string("id", store.id.as_ref());
    writer.list("store", group);
    writer
}

fn read_keystore(mut reader: Reader) -> Result<Keystore, String> {
    let mut group = reader.list("archive")?;
    let archive = Archive {
        rows: group.int("rows")?,
        sha384: group.string("sha384")?,
    };
    group.finish()?;
    let mut group = reader.list("audit")?;
    let audit = Audit {
        key_number: group.int("key_number")?,
        last_record_mac: group.string("last_record_mac")?,
    };
    group.finish()?;
    let mut group = reader.list("chain")?;
    let chain = Chain {
        key_number: required(group.int("key_number")?, "chain.key_number")?,
        previous_mac: required(group.string("previous_mac")?, "chain.previous_mac")?,
        record_mac: group.string("record_mac")?,
        sequence: required(group.int("sequence")?, "chain.sequence")?,
    };
    group.finish()?;
    let mut group = reader.list("change")?;
    let change = Change {
        reason: group.string("reason")?,
    };
    group.finish()?;
    let mut group = reader.list("format")?;
    let format = Format {
        version: group.int("version")?,
    };
    group.finish()?;
    let mut group = reader.list("key")?;
    let key = Key {
        kind: group.string("kind")?,
        name: group.string("name")?,
        state: group.string("state")?,
        version: group.int("version")?,
        version_id: group.string("version_id")?,
    };
    group.finish()?;
    let mut group = reader.list("problem")?;
    let problem = Problem {
        kind: group.string("kind")?,
    };
    group.finish()?;
    let mut group = reader.list("restore")?;
    let restore = Restore {
        previous_head: group.string("previous_head")?,
    };
    group.finish()?;
    let mut group = reader.list("slot")?;
    let slot = Slot {
        alias: group.string("alias")?,
        index: group.int("index")?,
        kind: group.string("kind")?,
    };
    group.finish()?;
    let mut group = reader.list("source")?;
    let source = Source {
        audit_head: group.string("audit_head")?,
        commitment: group.string("commitment")?,
        generation: group.int("generation")?,
        store_id: group.string("store_id")?,
    };
    group.finish()?;
    let mut group = reader.list("store")?;
    let store = Store {
        id: group.string("id")?,
    };
    group.finish()?;
    reader.finish()?;
    Ok(Keystore {
        archive,
        audit,
        chain,
        change,
        format,
        key,
        problem,
        restore,
        slot,
        source,
        store,
    })
}

impl Serialize for AuditRow {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let AuditAttributes {
            keystore,
            process_owner,
            process_pid,
        } = &self.attributes;
        let mut attributes = Writer::default();
        attributes.list("keystore", write_keystore(keystore));
        attributes.string("process.owner", process_owner.as_ref());
        attributes.int("process.pid", process_pid.map(u64::from));
        LogRecord {
            attributes: attributes.0,
            event_name: self.event_name.clone(),
            severity_number: self.severity_number,
            severity_text: self.severity_text.clone(),
            time_unix_nano: self.time_unix_nano.to_string(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AuditRow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let record = LogRecord::deserialize(deserializer)?;
        let read = || -> Result<Self, String> {
            let mut reader = Reader(record.attributes);
            let keystore = reader.take("keystore");
            let Some(AnyValue::List(keystore)) = keystore else {
                return Err("keystore is not a kvlistValue".to_owned());
            };
            let attributes = AuditAttributes {
                keystore: read_keystore(Reader(keystore.values))?,
                process_owner: reader.string("process.owner")?,
                process_pid: reader.int("process.pid")?,
            };
            reader.finish()?;
            Ok(Self {
                time_unix_nano: decimal(&record.time_unix_nano)
                    .ok_or("timeUnixNano is not a decimal integer")?,
                severity_number: record.severity_number,
                severity_text: record.severity_text,
                event_name: record.event_name,
                attributes,
            })
        };
        read().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{AES, EventRecorder, REASON, new_store, open, subfolder, test_folder};
    use crate::{Error, NewMaterial, OpenOptions, format};

    /// The fields of an OTLP `KeyValueList` as `(key, value)`, in stored order.
    fn otlp_values(list: &serde_json::Value) -> Vec<(String, serde_json::Value)> {
        list.as_array()
            .expect("an array of KeyValue")
            .iter()
            .map(|pair| {
                let object = pair.as_object().expect("a KeyValue object");
                assert_eq!(
                    object.keys().collect::<Vec<_>>(),
                    ["key", "value"],
                    "{pair}"
                );
                let value = object["value"].as_object().expect("an AnyValue object");
                assert_eq!(value.len(), 1, "one AnyValue field: {pair}");
                (
                    object["key"].as_str().expect("a key").to_owned(),
                    object["value"].clone(),
                )
            })
            .collect()
    }

    /// The groups of the `keystore` attribute, each as `(field, AnyValue)`.
    fn keystore_groups(
        attributes: &[(String, serde_json::Value)],
    ) -> Vec<(String, Vec<(String, serde_json::Value)>)> {
        let (_, keystore) = attributes
            .iter()
            .find(|(key, _)| key == "keystore")
            .expect("the keystore attribute");
        otlp_values(&keystore["kvlistValue"]["values"])
            .into_iter()
            .map(|(group, value)| (group, otlp_values(&value["kvlistValue"]["values"])))
            .collect()
    }

    #[test]
    fn a_written_audit_row_is_an_otlp_json_log_record() {
        let folder = test_folder();
        let (_path, mut store, _) = new_store(folder.path());
        let before = jiff::Timestamp::now().as_nanosecond();
        let info = store
            .create_key("k", AES, NewMaterial::Generate, &REASON)
            .expect("key");
        let after = jiff::Timestamp::now().as_nanosecond();
        let rows = store.audit().expect("audit");
        let row: serde_json::Value =
            serde_json::from_slice(&format::to_json(rows.last().expect("row"))).expect("json");
        let record = row.as_object().expect("a LogRecord object");
        assert_eq!(
            record.keys().collect::<Vec<_>>(),
            [
                "attributes",
                "eventName",
                "severityNumber",
                "severityText",
                "timeUnixNano"
            ]
        );
        let time: i128 = record["timeUnixNano"]
            .as_str()
            .expect("timeUnixNano is a string")
            .parse()
            .expect("decimal nanoseconds");
        assert!((before..=after).contains(&time), "{time}");
        assert_eq!(record["severityNumber"], serde_json::json!(9));
        assert_eq!(record["severityText"], serde_json::json!("INFO"));
        assert_eq!(record["eventName"], serde_json::json!("key.created"));

        let attributes = otlp_values(&record["attributes"]);
        let keys: Vec<&str> = attributes.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys.first(), Some(&"keystore"));
        let owner = ["USERNAME", "USER"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| format::is_printable(value, 64));
        let mut expected = vec![(
            "process.pid",
            serde_json::json!({"intValue": std::process::id().to_string()}),
        )];
        if let Some(owner) = owner {
            expected.insert(
                0,
                ("process.owner", serde_json::json!({ "stringValue": owner })),
            );
        }
        assert_eq!(
            attributes[1..]
                .iter()
                .map(|(key, value)| (key.as_str(), value.clone()))
                .collect::<Vec<_>>(),
            expected
        );

        let string = |text: &str| serde_json::json!({ "stringValue": text });
        let integer = |number: u64| serde_json::json!({ "intValue": number.to_string() });
        let groups = keystore_groups(&attributes);
        let names: Vec<&str> = groups.iter().map(|(group, _)| group.as_str()).collect();
        assert_eq!(names, ["chain", "change", "key"]);
        let previous = rows[rows.len() - 2].clone();
        let previous: serde_json::Value =
            serde_json::from_slice(&format::to_json(&previous)).expect("json");
        let previous_chain = &keystore_groups(&otlp_values(&previous["attributes"]))[0].1;
        let previous_mac = previous_chain
            .iter()
            .find(|(field, _)| field == "record_mac")
            .expect("the previous record_mac")
            .1["stringValue"]
            .as_str()
            .expect("hex")
            .to_owned();
        let chain = &groups[0].1;
        let chain_fields: Vec<&str> = chain.iter().map(|(field, _)| field.as_str()).collect();
        assert_eq!(
            chain_fields,
            ["key_number", "previous_mac", "record_mac", "sequence"]
        );
        assert_eq!(chain[0].1, integer(1));
        assert_eq!(chain[1].1, string(&previous_mac));
        let record_mac = chain[2].1["stringValue"].as_str().expect("hex");
        assert_eq!(hex::decode(record_mac).expect("hex").len(), 48);
        assert_eq!(chain[3].1, integer(2));
        assert_eq!(groups[1].1, [("reason".to_owned(), string("test"))]);
        assert_eq!(
            groups[2].1,
            [
                ("kind".to_owned(), string("aes-256-gcm")),
                ("name".to_owned(), string("k")),
                ("version".to_owned(), integer(1)),
                (
                    "version_id".to_owned(),
                    string(&hex::encode(info.version_id))
                ),
            ]
        );
        for (group, fields) in &groups {
            assert!(!group.contains('.'), "{group}");
            for (field, _) in fields {
                assert!(!field.contains('.'), "{group}.{field}");
            }
        }
    }

    #[test]
    fn an_audit_row_outside_the_otlp_shape_is_rejected() {
        let folder = test_folder();
        let (_path, store, _) = new_store(folder.path());
        let row =
            String::from_utf8(format::to_json(&store.audit().expect("audit")[0])).expect("text");
        format::parse_canonical::<crate::AuditRow>(row.as_bytes()).expect("the row reads");
        let pid = format!("{{\"intValue\":\"{}\"}}", std::process::id());
        let variants = [
            row.replacen('{', "{\"observedTimeUnixNano\":\"1\",", 1),
            row.replacen(
                "\"eventName\"",
                "\"attributes2\":[],\"eventName\"",
                1,
            ),
            row.replacen("{\"key\":\"store\"", "{\"key\":\"store.id\"", 1),
            row.replacen("{\"key\":\"id\"", "{\"key\":\"store_id\"", 1),
            row.replacen("{\"key\":\"chain\"", "{\"key\":\"other\"", 1),
            row.replacen(
                "{\"key\":\"process.pid\"",
                "{\"key\":\"keystore.store.id\",\"value\":{\"stringValue\":\"a\"}},{\"key\":\"process.pid\"",
                1,
            ),
            row.replacen(
                &format!("{{\"key\":\"process.pid\",\"value\":{pid}}}"),
                &format!(
                    "{{\"key\":\"process.pid\",\"value\":{pid}}},{{\"key\":\"process.pid\",\"value\":{pid}}}"
                ),
                1,
            ),
            row.replacen(&pid, &pid.replace("intValue", "stringValue"), 1),
            row.replacen(&pid, &format!("{{\"intValue\":{}}}", std::process::id()), 1),
            row.replacen(
                "{\"intValue\":\"0\"}",
                "{\"intValue\":\"00\"}",
                1,
            ),
            row.replacen(
                "{\"intValue\":\"0\"}",
                "{\"intValue\":\"9007199254740992\"}",
                1,
            ),
            row.replacen("{\"key\":\"sequence\"", "{\"key\":\"sequenc\"", 1),
            row.replacen("\"severityNumber\":9", "\"severityNumber\":\"9\"", 1),
            row.replacen(
                "\"timeUnixNano\":\"",
                "\"timeUnixNano\":\"+",
                1,
            ),
        ];
        for variant in variants {
            assert_ne!(variant, row);
            assert!(
                matches!(
                    format::parse_canonical::<crate::AuditRow>(variant.as_bytes()),
                    Err(Error::Corrupted)
                ),
                "{variant}"
            );
        }
    }

    #[test]
    fn keystore_events_use_opentelemetry_names() {
        let recorder = std::sync::Arc::new(EventRecorder::default());
        let folder = test_folder();
        tracing::subscriber::with_default(recorder.clone(), || {
            // Another test thread can register a callsite without a subscriber
            // while this one is set, which caches "never" for it. The first pass
            // registers the callsites, and the rebuild then gives them this
            // subscriber's interest.
            for pass in ["first", "second"] {
                tracing::callsite::rebuild_interest_cache();
                recorder.0.lock().expect("events").clear();
                let (path, _store, text) = new_store(&subfolder(folder.path(), pass));
                open(&path, &text, &OpenOptions::default()).expect("open");
            }
        });
        let events = recorder.0.lock().expect("events").clone();
        let fields = |name: &str| {
            events
                .iter()
                .find(|(event, _)| event == name)
                .unwrap_or_else(|| panic!("no {name} event in {events:?}"))
                .1
                .clone()
        };
        for name in ["keystore.created", "keystore.slot.added"] {
            assert_eq!(
                fields(name),
                [
                    "message",
                    "keystore.store.generation",
                    "keystore.store.head",
                    "keystore.chain.record_mac",
                ]
            );
        }
        assert_eq!(
            fields("keystore.unlocked"),
            [
                "message",
                "keystore.slot.index",
                "keystore.store.generation"
            ]
        );
    }
}
