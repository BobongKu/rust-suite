use super::error_signature::ErrorSignature;
use super::probe::Probe;

/// One database's own probes and the errors that name it. The generic file is one of these too.
///
/// Java record `Dbms(String id, String title, List<Probe> probes, List<ErrorSignature> signatures)`.
// Note: Java's compact constructor wraps both lists with List.copyOf, which makes them
// unmodifiable and rejects a null element; in Rust the struct owns its Vecs, so no caller can
// change them afterwards and no element can be null. The record's generated equals/hashCode are
// not derived because `signatures` holds an ErrorSignature, whose Pattern keeps identity equality
// in Java rather than a component-wise one.
pub struct Dbms {
    pub id: String,
    pub title: String,
    pub probes: Vec<Probe>,
    pub signatures: Vec<ErrorSignature>,
}
