use std::time::SystemTime;

#[derive(Clone)]
pub struct Alert {
    pub time: SystemTime,
    pub tool: String,
    pub message: String,
    pub repeats: i32,
}

impl Alert {
    pub fn new(tool: Option<String>, message: Option<String>) -> Self {
        Self {
            time: SystemTime::now(),
            tool: tool.unwrap_or_else(|| "suite".to_string()),
            message: message.unwrap_or_else(String::new),
            repeats: 1,
        }
    }
}
