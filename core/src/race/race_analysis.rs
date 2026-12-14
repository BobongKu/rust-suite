use crate::core::http_client::Result as HttpClientResult;

use super::outcome::Outcome;
use super::round::Round;
use super::signature::Signature;

/// Outcomes with the same signature; the largest group first, ties in the order first seen.
// Note: the record's accessors key(), label() and outcomes() are public fields, and its
// generated canonical constructor is the struct literal. Java's List<Outcome> shares the round's
// Outcome objects, so the Vec borrows them for the same lifetime as the input Round.
pub struct Group<'a> {
    pub key: String,
    pub label: String,
    pub outcomes: Vec<&'a Outcome>,
}

impl Group<'_> {
    pub fn count(&self) -> i32 {
        self.outcomes.len() as i32
    }
}

pub fn groups<'a>(round: &'a Round, signature: &dyn Signature) -> Vec<Group<'a>> {
    // Note: java.util.LinkedHashMap<String, Group> has no std equivalent; this Vec uses
    // Group.key for lookup and retains first-seen order for the later stable sort.
    let mut by_key: Vec<Group<'a>> = Vec::new();
    for o in &round.outcomes {
        let key = match &o.result {
            Some(result) => signature.key(Some(result)),
            None => signature.key(Some(&failed(o))),
        };
        let index = by_key.iter().position(|g| g.key == key);
        if index.is_none() {
            let label = match &o.result {
                Some(result) => signature.label(Some(result)),
                None => signature.label(Some(&failed(o))),
            };
            by_key.push(Group {
                key,
                label,
                outcomes: Vec::new(),
            });
        }
        let index = index.unwrap_or(by_key.len() - 1);
        by_key[index].outcomes.push(o);
    }
    let mut out = by_key;
    out.sort_by(|a, b| b.count().cmp(&a.count())); // stable: ties keep the order first seen
    out
}

fn failed(o: &Outcome) -> HttpClientResult {
    let mut r = HttpClientResult::new();
    r.error = o.error.clone().unwrap_or_default();
    r
}
