use std::collections::{HashMap, HashSet};

use regex::RegexBuilder;

use super::dbms::Dbms;
use super::error_signature::ErrorSignature;
use super::probe::{Probe, Role, LEAST_LIKELY, MAX_DELAY_SECONDS, MOST_LIKELY};
use super::technique::Technique;

/// Reads a database's file: tab-separated lines, `title`, `error` and `probe`.
/// A `#` in the first column starts a comment. The payload is the rest of the line, so it may hold bars and spaces.
// Note: Java's package-private `final class ProbeFile` with a private constructor becomes this
// unit struct; `parse` is public so the integration test (another crate) can call it.
pub struct ProbeFile;

const PROBE_FIELDS: usize = 9; // probe, technique, context, pair, role, delay, priority, note, payload

impl ProbeFile {
    /// @throws IllegalArgumentException with the file, the line and the reason when a line is not acceptable
    pub fn parse(id: &str, lines: &[String]) -> Result<Dbms, String> {
        let mut title: Option<String> = None;
        let mut probes: Vec<Probe> = Vec::new();
        let mut signatures: Vec<ErrorSignature> = Vec::new();
        let mut payloads: HashSet<String> = HashSet::new();
        let mut pairs: HashMap<String, Vec<Probe>> = HashMap::new();
        for (i, line) in lines.iter().enumerate() {
            let n = i + 1;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.splitn(PROBE_FIELDS, '\t').collect();
            let parsed = (|| -> Result<(), String> {
                match f[0] {
                    "title" => {
                        need(f.len() == 2, "a title line is: title, a tab, the title".to_string())?;
                        title = Some(f[1].to_string());
                    }
                    "error" => {
                        need(
                            f.len() == 3,
                            "an error line is: error, a label, a regular expression".to_string(),
                        )?;
                        // Note: Java's Pattern.CASE_INSENSITIVE folds ASCII only. A str
                        // regex cannot use (?i-u) when the pattern has `.` (the engine rejects a
                        // pattern that could match invalid UTF-8), so this uses Unicode folding;
                        // the bundled patterns and payloads are ASCII, where the two agree.
                        let pattern = RegexBuilder::new(f[2])
                            .case_insensitive(true)
                            .build()
                            .map_err(|e| format!("the expression does not compile: {}", e))?;
                        signatures.push(ErrorSignature {
                            label: f[1].to_string(),
                            pattern,
                        });
                    }
                    "probe" => {
                        need(
                            f.len() == PROBE_FIELDS,
                            format!("a probe line has {} fields", PROBE_FIELDS),
                        )?;
                        let p = probe(&f)?;
                        need(
                            payloads.insert(p.text.clone()),
                            "the payload is already in this file".to_string(),
                        )?;
                        if p.role.is_some() {
                            let variants = pairs.entry(p.pair.clone()).or_default();
                            need(
                                variants.iter().all(|v| v.role != p.role),
                                "the pair has this variant already".to_string(),
                            )?;
                            need(
                                variants.iter().all(|v| v.priority == p.priority),
                                "both variants of a pair share a priority".to_string(),
                            )?;
                            variants.push(p.clone());
                        }
                        probes.push(p);
                    }
                    other => {
                        return Err(format!("unknown line type '{}'", other));
                    }
                }
                Ok(())
            })();
            parsed.map_err(|e| format!("{} line {}: {}", id, n, e))?;
        }
        if title.is_none() {
            return Err(format!("{}: the file has no title line", id));
        }
        for (key, variants) in pairs.iter() {
            if variants.len() != 2 {
                return Err(format!(
                    "{}: the pair '{}' needs a true and a false variant",
                    id, key
                ));
            }
        }
        Ok(Dbms {
            id: id.to_string(),
            title: title.unwrap(),
            probes,
            signatures,
        })
    }
}

fn probe(f: &[&str]) -> Result<Probe, String> {
    let technique = technique(f[1])?;
    let mut delay = 0;
    if technique == Technique::Time {
        delay = integer(f[5], "a time probe needs a delay in seconds")?;
        need(
            delay >= 1 && delay <= MAX_DELAY_SECONDS,
            format!("the delay must be 1 to {} seconds", MAX_DELAY_SECONDS),
        )?;
    } else {
        need(f[5].is_empty(), "only a time probe has a delay".to_string())?;
    }
    let priority = integer(f[6], "a probe needs a priority, 1 to 9")?;
    need(
        priority >= MOST_LIKELY && priority <= LEAST_LIKELY,
        format!("the priority must be {} to {}", MOST_LIKELY, LEAST_LIKELY),
    )?;
    let mut role: Option<Role> = None;
    if technique == Technique::Boolean {
        need(
            !f[3].is_empty(),
            "a boolean probe needs a pair name".to_string(),
        )?;
        role = Some(role_of(f[4])?);
    } else {
        need(
            f[3].is_empty() && f[4].is_empty(),
            "only a boolean probe has a pair and a role".to_string(),
        )?;
    }
    need(!f[8].is_empty(), "the payload is empty".to_string())?;
    Ok(Probe {
        text: f[8].to_string(),
        technique,
        context: f[2].to_string(),
        pair: f[3].to_string(),
        role,
        delay_seconds: delay,
        priority,
        note: f[7].to_string(),
    })
}

fn technique(text: &str) -> Result<Technique, String> {
    match text {
        "ERROR" => Ok(Technique::Error),
        "BOOLEAN" => Ok(Technique::Boolean),
        "TIME" => Ok(Technique::Time),
        _ => Err(format!("unknown technique '{}'", text)),
    }
}

fn role_of(text: &str) -> Result<Role, String> {
    match text {
        "TRUE" => Ok(Role::TRUE),
        "FALSE" => Ok(Role::FALSE),
        _ => Err("a boolean probe's role is TRUE or FALSE".to_string()),
    }
}

fn integer(text: &str, reason: &str) -> Result<i32, String> {
    text.parse::<i32>().map_err(|_| reason.to_string())
}

fn need(ok: bool, reason: String) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(reason)
    }
}
