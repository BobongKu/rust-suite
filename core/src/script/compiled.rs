/// A compiled script, or its errors, each as `line N: message` at the script's own line.
///
/// Java record `Compiled<T>(T fn, String className, List<String> errors)`.
// Note: `fn` is a Rust keyword; the raw identifier keeps the record component's own name.
pub struct Compiled<T> {
    pub r#fn: T,
    pub class_name: String,
    pub errors: Vec<String>,
}

impl<T> Compiled<T> {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}
