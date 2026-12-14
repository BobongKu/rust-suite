use std::fmt;

/// A single request parameter with its byte offsets in the message.
pub struct Param {
    name: String,
    value: String,
    r#type: Type,
    name_start: i32,
    name_end: i32,
    value_start: i32,
    value_end: i32,
}

// Note: Java enum values are immutable singletons; Copy/PartialEq/Eq give the same value use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Type {
    Url,
    Body,
    Cookie,
    Multipart,
    Xml,
    Json,
    Header,
}

impl Param {
    pub fn new(
        name: String,
        value: String,
        r#type: Type,
        name_start: i32,
        name_end: i32,
        value_start: i32,
        value_end: i32,
    ) -> Self {
        Self {
            name,
            value,
            r#type,
            name_start,
            name_end,
            value_start,
            value_end,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn r#type(&self) -> &Type {
        &self.r#type
    }

    pub fn name_start(&self) -> i32 {
        self.name_start
    }

    pub fn name_end(&self) -> i32 {
        self.name_end
    }

    pub fn value_start(&self) -> i32 {
        self.value_start
    }

    pub fn value_end(&self) -> i32 {
        self.value_end
    }

    pub fn type_label(&self) -> &'static str {
        match self.r#type {
            Type::Url => "URL param",
            Type::Body => "body param",
            Type::Cookie => "cookie",
            Type::Multipart => "multipart param",
            Type::Xml => "XML parameter",
            Type::Json => "JSON parameter",
            Type::Header => "HTTP header",
        }
    }
}

impl fmt::Display for Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.type_label(), self.name)
    }
}
