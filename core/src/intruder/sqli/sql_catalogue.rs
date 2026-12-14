use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::OnceLock;

use super::dbms::Dbms;
use super::probe::Probe;
use super::probe_file::ProbeFile;

/// One entry of the "Add from list" chooser: its title (with how many payloads) and its probes,
/// the most likely first, each payload once.
#[derive(Clone)]
pub struct NamedList {
    pub name: String,
    pub probes: Vec<Probe>,
}

impl NamedList {
    /// Every payload, the most likely first.
    pub fn items(&self) -> Vec<String> {
        self.items_limit(i32::MAX)
    }

    /// The first `limit` payloads, the most likely first. A true and a false variant are never parted:
    /// when the limit falls between them, the partner comes too, so the result may be one over.
    // Note: Rust has no overloading; Java's items(int) is items_limit.
    pub fn items_limit(&self, limit: i32) -> Vec<String> {
        if limit < 1 {
            panic!("the limit must be at least 1");
        }
        let take = (limit as usize).min(self.probes.len());
        let mut pairs: HashSet<String> = HashSet::new();
        for p in &self.probes[..take] {
            if p.role.is_some() {
                pairs.insert(p.pair.clone());
            }
        }
        let mut out = Vec::new();
        for (i, p) in self.probes.iter().enumerate() {
            if i < take || (p.role.is_some() && pairs.contains(&p.pair)) {
                out.push(p.text.clone());
            }
        }
        out
    }
}

/// The bundled databases, read once from the files beside this class, and the payload lists made from them.
/// Nothing in it changes after it is built.
pub struct SqlCatalogue {
    databases: Vec<Dbms>,
}

const GENERIC: &str = "generic";

// Note: Java's Holder.STANDARD is a class-loading-time singleton; OnceLock gives one
// lazily-built standard catalogue for the process.
static STANDARD: OnceLock<SqlCatalogue> = OnceLock::new();

impl SqlCatalogue {
    /// The bundled catalogue.
    pub fn standard() -> &'static SqlCatalogue {
        STANDARD.get_or_init(Self::load)
    }

    fn new(databases: Vec<Dbms>) -> Self {
        Self { databases }
    }

    fn load() -> Self {
        let mut all = Vec::new();
        for raw in lines("index.txt") {
            let id = raw.trim();
            if !id.is_empty() {
                let parsed = ProbeFile::parse(id, &lines(&format!("{}.txt", id)))
                    .unwrap_or_else(|e| panic!("{}", e));
                all.push(parsed);
            }
        }
        Self::new(all)
    }

    /// The generic file and each database's own.
    pub fn databases(&self) -> &[Dbms] {
        &self.databases
    }

    /// The lists the chooser offers: any database (the generic probes), each database alphabetically (the generic
    /// probes and its own), and all databases. Each runs from the most likely probe to the least, and holds
    /// a payload once.
    pub fn lists(&self) -> Vec<NamedList> {
        let generic = self
            .databases
            .iter()
            .find(|d| d.id == GENERIC)
            .expect("the generic database is missing");
        let mut others: Vec<&Dbms> = self.databases.iter().filter(|d| d.id != GENERIC).collect();
        others.sort_by(|a, b| match a.title.to_lowercase().cmp(&b.title.to_lowercase()) {
            Ordering::Equal => Ordering::Equal,
            other => other,
        });
        let mut out = Vec::new();
        out.push(named("any database", &generic.probes));
        let mut everything = generic.probes.clone();
        for d in others {
            let mut probes = generic.probes.clone();
            probes.extend(d.probes.iter().cloned());
            out.push(named(&d.title, &probes));
            everything.extend(d.probes.iter().cloned());
        }
        out.push(named("all databases", &everything));
        out
    }

    /// Every probe, in any database, whose payload is exactly this text; none when it is not one of ours.
    pub fn probes_for(&self, payload: &str) -> Vec<Probe> {
        let mut out = Vec::new();
        for d in &self.databases {
            for p in &d.probes {
                if p.text == payload {
                    out.push(p.clone());
                }
            }
        }
        out
    }
}

fn named(what: &str, probes: &[Probe]) -> NamedList {
    let mut sorted = probes.to_vec();
    sorted.sort_by_key(|p| p.priority); // stable: equal priorities keep their order
    let mut once = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut waits = 0;
    let mut delay = 0;
    for p in sorted {
        if !seen.insert(p.text.clone()) {
            continue;
        }
        if p.technique == super::technique::Technique::Time {
            waits += 1;
            delay = delay.max(p.delay_seconds);
        }
        once.push(p);
    }
    let detail = if waits > 0 {
        format!("{} payloads, {} wait {} s", once.len(), waits, delay)
    } else {
        format!("{} payloads", once.len())
    };
    NamedList {
        name: format!("SQL injection for {} ({})", what, detail),
        probes: once,
    }
}

fn data_dir() -> PathBuf {
    // Note: Java loads these beside the class from the jar with getResourceAsStream. Rust has
    // no classpath; the data directory shipped in this crate is resolved from CARGO_MANIFEST_DIR,
    // which is fixed at compile time and exists in the source/test tree.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/intruder/sqli")
}

fn lines(resource: &str) -> Vec<String> {
    let path = data_dir().join(resource);
    match std::fs::read_to_string(&path) {
        // Note: Java's BufferedReader.readLine splits on \r, \n and \r\n; the bundled files
        // use \n, so str::lines() yields the same lines.
        Ok(text) => text.lines().map(str::to_string).collect(),
        Err(_) => panic!("the SQL injection file {} is missing", resource),
    }
}
