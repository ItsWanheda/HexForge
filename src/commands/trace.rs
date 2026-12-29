use crate::output::JsonValue;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::Path;

const MAX_TRACE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EVENTS: usize = 2_000_000;
const MAX_PREVIEW_EVENTS: usize = 100;

#[derive(Debug)]
struct TraceEvent {
    name: String,
    category: String,
    phase: String,
    timestamp: Option<f64>,
    duration: Option<f64>,
    process: Option<i64>,
    thread: Option<i64>,
    address: Option<String>,
}

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_TRACE_BYTES {
        return Err(invalid(format!(
            "trace exceeds the {} MiB input limit",
            MAX_TRACE_BYTES / (1024 * 1024)
        )).into());
    }
    let input = fs::read_to_string(path)?;
    let root = serde_json::from_str::<Value>(&input);
    let values = match root {
        Ok(Value::Array(values)) => values,
        Ok(Value::Object(mut object)) => {
            if let Some(Value::Array(events)) = object.remove("traceEvents") {
                events
            } else {
                vec![Value::Object(object)]
            }
        }
        Ok(_) => return Err(invalid("trace JSON root must be an object or event array").into()),
        Err(_) => parse_json_lines(&input)?,
    };
    if values.len() > MAX_EVENTS {
        return Err(invalid(format!(
            "trace exceeds the {MAX_EVENTS} event limit"
        )).into());
    }

    let mut events = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let Some(object) = value.as_object() else {
            continue;
        };
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed")
            .to_string();
        let category = object
            .get("cat")
            .and_then(Value::as_str)
            .unwrap_or("uncategorized")
            .to_string();
        let phase = object
            .get("ph")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string();
        let timestamp = number_field(object.get("ts"));
        let duration = number_field(object.get("dur"));
        let process = object.get("pid").and_then(Value::as_i64);
        let thread = object.get("tid").and_then(Value::as_i64);
        let address = object
            .get("args")
            .and_then(Value::as_object)
            .and_then(|args| {
                ["ip", "pc", "address", "instruction_pointer"]
                    .iter()
                    .find_map(|key| args.get(*key))
            })
            .map(value_to_string);
        events.push((
            index,
            TraceEvent {
                name,
                category,
                phase,
                timestamp,
                duration,
                process,
                thread,
                address,
            },
        ));
    }

    let mut categories = BTreeMap::<String, u64>::new();
    let mut phases = BTreeMap::<String, u64>::new();
    let mut process_ids = BTreeSet::new();
    let mut thread_pairs = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut first_timestamp: Option<f64> = None;
    let mut last_timestamp: Option<f64> = None;
    let mut total_duration = 0.0_f64;

    for (_, event) in &events {
        *categories.entry(event.category.clone()).or_default() += 1;
        *phases.entry(event.phase.clone()).or_default() += 1;
        names.insert(event.name.clone());
        if let Some(process) = event.process {
            process_ids.insert(process);
        }
        if let (Some(process), Some(thread)) = (event.process, event.thread) {
            thread_pairs.insert((process, thread));
        }
        if let Some(address) = &event.address {
            addresses.insert(address.clone());
        }
        if let Some(timestamp) = event.timestamp {
            first_timestamp = Some(first_timestamp.map_or(timestamp, |value| value.min(timestamp)));
            last_timestamp = Some(last_timestamp.map_or(timestamp, |value| value.max(timestamp)));
        }
        if let Some(duration) = event
            .duration
            .filter(|duration| duration.is_finite() && *duration >= 0.0)
        {
            total_duration += duration;
        }
    }

    let preview = events
        .iter()
        .take(MAX_PREVIEW_EVENTS)
        .map(|(index, event)| {
            JsonValue::object([
                ("index", JsonValue::U64(*index as u64)),
                ("name", JsonValue::string(&event.name)),
                ("category", JsonValue::string(&event.category)),
                ("phase", JsonValue::string(&event.phase)),
                (
                    "timestamp_us",
                    event
                        .timestamp
                        .map(JsonValue::F64)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "duration_us",
                    event
                        .duration
                        .map(JsonValue::F64)
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "pid",
                    event.process.map(JsonValue::I64).unwrap_or(JsonValue::Null),
                ),
                (
                    "tid",
                    event.thread.map(JsonValue::I64).unwrap_or(JsonValue::Null),
                ),
                (
                    "address",
                    event
                        .address
                        .clone()
                        .map(JsonValue::string)
                        .unwrap_or(JsonValue::Null),
                ),
            ])
        })
        .collect::<Vec<_>>();

    if json {
        println!(
            "{}",
            JsonValue::object([
                ("schema_version", JsonValue::string("1")),
                ("command", JsonValue::string("trace")),
                ("file", JsonValue::string(path.display().to_string())),
                ("event_count", JsonValue::U64(events.len() as u64)),
                ("unique_event_names", JsonValue::U64(names.len() as u64)),
                ("process_count", JsonValue::U64(process_ids.len() as u64)),
                ("thread_count", JsonValue::U64(thread_pairs.len() as u64)),
                ("address_count", JsonValue::U64(addresses.len() as u64)),
                ("first_timestamp_us", first_timestamp.map(JsonValue::F64).unwrap_or(JsonValue::Null)),
                ("last_timestamp_us", last_timestamp.map(JsonValue::F64).unwrap_or(JsonValue::Null)),
                ("duration_sum_us", JsonValue::F64(total_duration)),
                ("categories", map_json(categories)),
                ("phases", map_json(phases)),
                ("preview_limit", JsonValue::U64(MAX_PREVIEW_EVENTS as u64)),
                ("events_preview", JsonValue::array(preview)),
                ("analysis", JsonValue::string("offline event summary and timestamp/process/thread/address correlation; no process attachment or execution")),
            ]).to_json()
        );
    } else {
        println!("HexForge - Trace Timeline");
        println!("File: {}", path.display());
        println!("Events: {}", events.len());
        println!("Unique names: {}", names.len());
        println!(
            "Processes: {} | Threads: {} | Address values: {}",
            process_ids.len(),
            thread_pairs.len(),
            addresses.len()
        );
        println!(
            "Timestamp range: {:?} .. {:?}",
            first_timestamp, last_timestamp
        );
        println!("Summed event durations: {:.3} us", total_duration);
        println!("Categories:");
        for (name, count) in categories {
            println!("  {name}: {count}");
        }
        println!("Phases:");
        for (name, count) in phases {
            println!("  {name}: {count}");
        }
        println!("First {} events:", preview.len());
        for (_, event) in events.iter().take(MAX_PREVIEW_EVENTS) {
            println!(
                "  ts={:?} pid={:?} tid={:?} [{}] {} {}",
                event.timestamp,
                event.process,
                event.thread,
                event.phase,
                event.category,
                event.name
            );
        }
        println!(
            "Trace data is user-supplied event evidence; it does not prove execution provenance."
        );
    }
    Ok(())
}

fn parse_json_lines(input: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut events = Vec::new();
    for (line_number, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        events.push(serde_json::from_str(line).map_err(|error| {
            invalid(format!(
                "trace JSONL line {} is invalid: {error}",
                line_number + 1
            ))
        })?);
        if events.len() > MAX_EVENTS {
            return Err(invalid(format!(
                "trace exceeds the {MAX_EVENTS} event limit"
            )).into());
        }
    }
    Ok(events)
}

fn number_field(value: Option<&Value>) -> Option<f64> {
    value
        .and_then(|value| {
            value
                .as_f64()
                .or_else(|| value.as_i64().map(|number| number as f64))
        })
        .filter(|number| number.is_finite())
}

fn value_to_string(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| value.to_string())
}

fn map_json(map: BTreeMap<String, u64>) -> JsonValue {
    JsonValue::object(
        map.into_iter()
            .map(|(key, value)| (key, JsonValue::U64(value))),
    )
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::{number_field, parse_json_lines};
    use serde_json::json;

    #[test]
    fn parses_trace_jsonl_events_and_numeric_timestamps() {
        let events =
            parse_json_lines("{\"name\":\"open\",\"ts\":12}\n{\"name\":\"read\",\"ts\":17}\n")
                .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(number_field(events[0].get("ts")), Some(12.0));
    }

    #[test]
    fn ignores_non_finite_timestamp_values() {
        assert_eq!(number_field(Some(&json!("not-a-number"))), None);
    }

    #[test]
    fn rejects_invalid_jsonl_with_line_number() {
        let error = parse_json_lines("{\"name\":\"valid\"}\nnot-json\n").unwrap_err();
        assert!(error.to_string().contains("line 2"));
    }
}
