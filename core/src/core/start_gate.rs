/// Called once before a send begins; it may wait, for example so that several sends start together.
pub trait StartGate {
    // Note: Result with std::io::Error carries Java's checked InterruptedException.
    fn r#await(&self) -> Result<(), std::io::Error>;
}
