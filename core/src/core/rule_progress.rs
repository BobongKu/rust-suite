//! What an audit has done, address by address: which of the scan's rules the
//! engine has started on each address it is auditing.
//!
//! The engine takes one rule across every address, then the next, and says
//! each time it starts a rule on an address. Those starts are kept here, with
//! the engine's own list of the scan's rules and how each stands. From the two
//! an address can be given a true figure, "12 of 47": 47 rules apply to it and
//! the engine has started 12 of them on it.
//!
//! What counts. A rule the engine runs once for a whole site is not a rule
//! for an address and is left out. So is a rule the engine skipped. A rule is
//! counted from the moment the engine starts it on the address: the engine
//! gives no word when one rule ends on one address. Where the first starts of
//! a rule were not heard, that rule is counted for an address only once the
//! engine reports the whole rule complete.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

/// One of a scan's rules on one site, as the engine reports it. State is C, R or P: complete, running, pending.
///
/// Java record `Rule(String site, int id, String name, boolean perSite, char state, boolean skipped, boolean missed)`.
#[derive(PartialEq, Eq)]
pub struct Rule {
    pub site: String,
    pub id: i32,
    pub name: String,
    pub per_site: bool,
    pub state: char,
    pub skipped: bool,
    pub missed: bool,
}

/// Rules started on an address out of those that apply to it.
#[derive(PartialEq, Eq)]
pub struct Count {
    pub run: i32,
    pub total: i32,
}

impl Count {
    pub fn done(&self) -> bool {
        self.total > 0 && self.run >= self.total
    }

    // Note: Java's `implements Comparable<Count>`; compare_to is Java's compareTo and its sign is the ordering.
    pub fn compare_to(&self, o: &Count) -> i32 {
        let left = (self.run as i64) * std::cmp::max(1, o.total as i64);
        let right = (o.run as i64) * std::cmp::max(1, self.total as i64);
        match left.cmp(&right) {
            Ordering::Less => -1,
            Ordering::Equal => match self.total.cmp(&o.total) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            },
            Ordering::Greater => 1,
        }
    }

    /// How far the address is through the checks that apply to it, 0 to 100.
    pub fn percent(&self) -> i32 {
        if self.total <= 0 {
            0
        } else {
            std::cmp::min(100, (self.run as i64) * 100 / (self.total as i64)) as i32
        }
    }
}

// Note: Java's record `toString()` maps to Display and prints "run of total".
impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of {}", self.run, self.total)
    }
}

// Note: java.util.BitSet has no std equivalent; this growable bit set keeps the get/set/nextSetBit
// semantics RuleProgress uses (indices are names.size() values, never negative).
struct BitSet {
    bits: Vec<bool>,
}

impl BitSet {
    fn new() -> BitSet {
        BitSet { bits: Vec::new() }
    }

    // Note: BitSet.get(int).
    fn get(&self, i: usize) -> bool {
        self.bits.get(i).copied().unwrap_or(false)
    }

    // Note: BitSet.set(int), growing as Java's BitSet does.
    fn set(&mut self, i: usize) {
        if i >= self.bits.len() {
            self.bits.resize(i + 1, false);
        }
        self.bits[i] = true;
    }

    // Note: BitSet.nextSetBit(int) answers -1 when none is set; Option carries that here.
    fn next_set_bit(&self, from: usize) -> Option<usize> {
        self.bits
            .iter()
            .skip(from)
            .position(|&b| b)
            .map(|p| p + from)
    }
}

// Note: java.util.LinkedHashMap has no std equivalent; insertion order is observable (save() and
// rules() iterate in it, and a put of an existing key keeps its place).
struct LinkedHashMap<V> {
    entries: Vec<(String, V)>,
}

impl<V> LinkedHashMap<V> {
    fn new() -> LinkedHashMap<V> {
        LinkedHashMap {
            entries: Vec::new(),
        }
    }

    // Note: LinkedHashMap.get(String).
    fn get(&self, k: &str) -> Option<&V> {
        self.entries
            .iter()
            .find(|(key, _)| key.as_str() == k)
            .map(|(_, v)| v)
    }

    // Note: LinkedHashMap.put: replace a present key in place, append a new one.
    fn put(&mut self, k: String, v: V) {
        if let Some(e) = self.entries.iter_mut().find(|(key, _)| key == &k) {
            e.1 = v;
        } else {
            self.entries.push((k, v));
        }
    }

    // Note: LinkedHashMap.computeIfAbsent.
    fn get_or_insert_with(&mut self, k: String, f: impl FnOnce() -> V) -> &mut V {
        let idx = match self.entries.iter().position(|(key, _)| key == &k) {
            Some(idx) => idx,
            None => {
                self.entries.push((k, f()));
                self.entries.len() - 1
            }
        };
        &mut self.entries[idx].1
    }

    // Note: LinkedHashMap.values().
    fn values(&self) -> impl Iterator<Item = &V> + '_ {
        self.entries.iter().map(|(_, v)| v)
    }

    // Note: iterating the entries of a local LinkedHashMap by consuming it, since Rust owns them.
    fn into_entries(self) -> Vec<(String, V)> {
        self.entries
    }
}

pub struct RuleProgress {
    addresses: Vec<String>,
    started: HashMap<String, BitSet>,
    names: Vec<String>,
    name_at: HashMap<String, usize>,
    by_site: LinkedHashMap<Vec<Rule>>,
    version: i32,
    // {addresses, addresses with every rule run}, for the version below
    // Note: Java leaves the array null until totals() computes it; totalsVersion = -1 forces that
    // first computation, so the zero value here is never observed.
    totals: [i32; 2],
    totals_version: i32,
}

// Note: Java's per-instance `synchronized` monitor maps to Rust ownership: mutating methods take
// `&mut self` and readers take `&self`; an owner that shares the instance wraps it in std::sync::Mutex.
impl RuleProgress {
    // Note: Java's implicit default constructor (the field initializers above it).
    pub fn new() -> RuleProgress {
        RuleProgress {
            addresses: Vec::new(),
            started: HashMap::new(),
            names: Vec::new(),
            name_at: HashMap::new(),
            by_site: LinkedHashMap::new(),
            version: 0,
            totals: [0, 0],
            totals_version: -1,
        }
    }

    /// The site of an address, written one way: scheme, host and port, the port always given.
    // Note: Java's `address == null` guard is unrepresentable for &str; an empty address takes the
    // same path below and also gives "".
    pub fn site(address: &str) -> String {
        let s = match address.find("://") {
            Some(s) => s,
            None => return address.to_lowercase(),
        };
        let scheme = address[..s].to_lowercase();
        let end = address[s + 3..].find('/').map(|i| i + s + 3);
        let host = match end {
            Some(end) => address[s + 3..end].to_lowercase(),
            None => address[s + 3..].to_lowercase(),
        };
        let host = match host.rfind('@') {
            Some(at) => host[at + 1..].to_string(),
            None => host,
        };
        // lastIndexOf answers -1 when absent; Option's None order matches that comparison exactly.
        let has_port = host.rfind(':') > host.rfind(']');
        let port = if has_port {
            ""
        } else if scheme == "https" {
            ":443"
        } else {
            ":80"
        };
        format!("{}://{}{}", scheme, host, port)
    }

    /// An address written one way: its site without a usual port, and its path without query or fragment.
    // Note: Java's `url == null` guard is unrepresentable for &str; an empty url takes the same path and also gives "".
    pub fn key(url: &str) -> String {
        let mut cut = url.len();
        let q = url.find('?');
        let h = url.find('#');
        if let Some(q) = q {
            cut = q;
        }
        if let Some(h) = h {
            if h < cut {
                cut = h;
            }
        }
        let u = &url[..cut];
        let s = match u.find("://") {
            Some(s) => s,
            None => return u.to_string(),
        };
        let end = u[s + 3..].find('/').map(|i| i + s + 3);
        let mut site = Self::site(u);
        let path = match end {
            Some(end) => &u[end..],
            None => "/",
        };
        if site.starts_with("http://") && site.ends_with(":80") {
            site.truncate(site.len() - 3);
        } else if site.starts_with("https://") && site.ends_with(":443") {
            site.truncate(site.len() - 4);
        }
        site + path
    }

    /// The engine has started this rule on this address.
    // Note: Java's `rule == null || address == null` guard is unrepresentable for &str parameters.
    pub fn started(&mut self, rule: &str, address: &str) {
        let key = Self::key(address);
        if !self.started.contains_key(&key) {
            self.started.insert(key.clone(), BitSet::new());
            self.addresses.push(key.clone());
            self.version += 1;
        }
        let n = match self.name_at.get(rule).copied() {
            Some(n) => n,
            None => {
                let n = self.names.len();
                let owned = rule.to_string();
                self.names.push(owned.clone());
                self.name_at.insert(owned, n);
                n
            }
        };
        // Note: Java keeps the BitSet reference from `started.get(key)`; Rust re-fetches the entry it
        // just inserted. The branch above guarantees it is there.
        let on = self.started.get_mut(&key).unwrap();
        if !on.get(n) {
            on.set(n);
            self.version += 1;
        }
    }

    /// The scan's rules as the engine has them now. The rules of each site named replace what was held for it.
    pub fn rules(&mut self, all: Vec<Rule>) {
        let mut fresh: LinkedHashMap<Vec<Rule>> = LinkedHashMap::new();
        for r in all {
            let site = Self::site(&r.site);
            fresh.get_or_insert_with(site, Vec::new).push(r);
        }
        for (k, v) in fresh.into_entries() {
            if self.by_site.get(&k) == Some(&v) {
                continue;
            }
            self.by_site.put(k, v);
            self.version += 1;
        }
    }

    /// Whether anything is held: an audit that reported its rule starts.
    pub fn known(&self) -> bool {
        !self.addresses.is_empty()
    }

    /// Changes each time anything here changes, so a view knows when to draw again.
    pub fn version(&self) -> i32 {
        self.version
    }

    /// The addresses the engine has started a rule on, in the order it first did, from the given one on.
    pub fn addresses(&self, from: i32) -> Vec<String> {
        if from >= self.addresses.len() as i32 {
            Vec::new()
        } else {
            self.addresses[std::cmp::max(0, from) as usize..].to_vec()
        }
    }

    fn counts(&self, r: &Rule) -> bool {
        !r.per_site && !r.skipped
    }

    fn ran(&self, r: &Rule, on: Option<&BitSet>) -> bool {
        let n = self.name_at.get(&r.name).copied();
        let started = match (n, on) {
            (Some(n), Some(on)) => on.get(n),
            _ => false,
        };
        started || (r.missed && r.state == 'C')
    }

    /// The figure for an address, or null where the rules of its site are not known.
    pub fn count(&self, address: &str) -> Option<Count> {
        let key = Self::key(address);
        let rules = match self.by_site.get(&Self::site(&key)) {
            Some(rules) => rules,
            None => return None,
        };
        let on = self.started.get(&key);
        let mut run = 0;
        let mut total = 0;
        for r in rules {
            if !self.counts(r) {
                continue;
            }
            total += 1;
            if self.ran(r, on) {
                run += 1;
            }
        }
        Some(Count { run, total })
    }

    /// The names of the rules that apply to an address and have not been started on it, in the engine's order.
    pub fn waiting(&self, address: &str) -> Vec<String> {
        let key = Self::key(address);
        let rules = self.by_site.get(&Self::site(&key));
        let mut out: Vec<String> = Vec::new();
        let rules = match rules {
            Some(rules) => rules,
            None => return out,
        };
        let on = self.started.get(&key);
        for r in rules {
            if self.counts(r) && !self.ran(r, on) {
                out.push(r.name.clone());
            }
        }
        out
    }

    /// The names of the rules the engine skipped on the site of an address: they are in no address's figure.
    pub fn skipped(&self, address: &str) -> Vec<String> {
        let key = Self::key(address);
        let rules = self.by_site.get(&Self::site(&key));
        let mut out: Vec<String> = Vec::new();
        if let Some(rules) = rules {
            for r in rules {
                if r.skipped && !r.per_site {
                    out.push(r.name.clone());
                }
            }
        }
        out
    }

    /// How many addresses there are, and on how many of them every rule has been started.
    pub fn totals(&mut self) -> [i32; 2] {
        if self.totals_version != self.version {
            let mut done = 0;
            for a in &self.addresses {
                let c = self.count(a);
                if c.is_some_and(|c| c.done()) {
                    done += 1;
                }
            }
            self.totals = [self.addresses.len() as i32, done];
            self.totals_version = self.version;
        }
        self.totals
    }

    // ------------------------------------------------------ kept in a project

    /// Everything here as text, for a project file; empty when nothing is held.
    pub fn save(&self) -> String {
        if self.addresses.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for rules in self.by_site.values() {
            for r in rules {
                out.push_str("R\t");
                out.push_str(&r.site);
                out.push('\t');
                out.push_str(&r.id.to_string());
                out.push('\t');
                out.push(if r.per_site { 'H' } else { 'A' });
                out.push('\t');
                out.push(r.state);
                out.push('\t');
                out.push(if r.skipped { '1' } else { '0' });
                out.push('\t');
                out.push(if r.missed { '1' } else { '0' });
                out.push('\t');
                out.push_str(&r.name);
                out.push('\n');
            }
        }
        for n in &self.names {
            out.push_str("N\t");
            out.push_str(n);
            out.push('\n');
        }
        for a in &self.addresses {
            out.push_str("A\t");
            out.push_str(a);
            out.push('\t');
            // Note: addresses and started are maintained together, so Java's lookup never answers null here.
            let on = self.started.get(a).unwrap();
            let mut first = true;
            let mut i = on.next_set_bit(0);
            while let Some(idx) = i {
                if !first {
                    out.push(',');
                }
                out.push_str(&idx.to_string());
                first = false;
                i = on.next_set_bit(idx + 1);
            }
            out.push('\n');
        }
        out
    }

    /// One rule from a line of [`RuleProgress::save`] without its leading letter, as the engine's add-on also writes them; null if it is not one.
    pub fn rule(line: &str) -> Option<Rule> {
        let f: Vec<&str> = line.splitn(7, '\t').collect();
        if f.len() < 7 || f[3].is_empty() {
            return None;
        }
        let id = match f[1].trim().parse::<i32>() {
            Ok(id) => id,
            Err(_) => return None,
        };
        Some(Rule {
            site: f[0].to_string(),
            id,
            name: f[6].to_string(),
            per_site: f[2] == "H",
            state: f[3].chars().next().unwrap(),
            skipped: f[4] == "1",
            missed: f[5] == "1",
        })
    }

    /// Take in what [`RuleProgress::save`] wrote. Lines that cannot be read are left out.
    // Note: Java's `saved == null` guard is unrepresentable for &str; an empty string is the same no-op.
    pub fn load(&mut self, saved: &str) {
        if saved.is_empty() {
            return;
        }
        let mut rules: Vec<Rule> = Vec::new();
        let mut their_names: Vec<String> = Vec::new();
        for line in saved.split('\n') {
            if line.starts_with("R\t") {
                let r = Self::rule(&line[2..]);
                if let Some(r) = r {
                    rules.push(r);
                }
            } else if line.starts_with("N\t") {
                their_names.push(line[2..].to_string());
            } else if line.starts_with("A\t") {
                let f: Vec<&str> = line.splitn(3, '\t').collect();
                if f.len() < 2 {
                    continue;
                }
                let mut any = false;
                if f.len() == 3 {
                    for n in f[2].split(',') {
                        match n.trim().parse::<i32>() {
                            Ok(i) => {
                                if i >= 0 && (i as usize) < their_names.len() {
                                    self.started(&their_names[i as usize], f[1]);
                                    any = true;
                                }
                            }
                            Err(_) => {
                                // left out
                            }
                        }
                    }
                }
                if !any {
                    let key = Self::key(f[1]);
                    if !self.started.contains_key(&key) {
                        self.started.insert(key.clone(), BitSet::new());
                        self.addresses.push(key.clone());
                        self.version += 1;
                    }
                }
            }
        }
        self.rules(rules);
    }
}
