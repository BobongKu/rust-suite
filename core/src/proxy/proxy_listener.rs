// serialVersionUID has no Rust counterpart: Java serialization only.

/// The port the proxy listens on unless told otherwise: the conventional 8080.
pub const DEFAULT_PORT: i32 = 8080;

/// Which addresses a listener accepts connections on.
// Note: Rust has no nested enum declarations; Java's ProxyListener.Bind is this module-level enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind {
    Loopback,
    All,
    Specific,
}

/// How the server certificate shown to a TLS client is chosen.
// Note: Rust has no nested enum declarations; Java's ProxyListener.Cert is this module-level enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cert {
    SelfSigned,
    PerHost,
    SpecificHostname,
    Custom,
}

/// Configuration for one listening port.
pub struct ProxyListener {
    pub running: bool,
    pub port: i32,
    pub bind: Bind,
    /// The address to bind when [`Bind::Specific`].
    pub bind_address: String,
    pub invisible: bool,
    pub redirect_host: String,
    pub redirect_port: i32,
    pub force_tls: bool,

    pub cert: Cert,
    /// The hostname to put in the certificate when [`Cert::SpecificHostname`].
    pub cert_hostname: String,
    /// The PKCS#12 file and its password when [`Cert::Custom`].
    pub cert_file: String,
    pub cert_password: String,

    /// Empty means the Java installation's default protocols.
    pub tls_protocols: String,
    pub http2: bool,
}

impl ProxyListener {
    pub fn new() -> ProxyListener {
        ProxyListener {
            running: true,
            port: DEFAULT_PORT,
            bind: Bind::Loopback,
            bind_address: String::new(),
            invisible: false,
            redirect_host: String::new(),
            redirect_port: 0,
            force_tls: false,
            cert: Cert::PerHost,
            cert_hostname: String::new(),
            cert_file: String::new(),
            cert_password: String::new(),
            tls_protocols: String::new(),
            http2: true,
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so the one-argument
    // form has its own name.
    pub fn new_with_port(port: i32) -> ProxyListener {
        let mut l = ProxyListener::new();
        l.port = port;
        l
    }

    /// Kept so projects saved before listeners grew a bind mode still load: the
    /// old field was a plain "loopback only" flag.
    pub fn loopback_only(&self) -> bool {
        self.bind == Bind::Loopback
    }

    /// The address this listener binds, as the interface column shows it.
    pub fn bind_host(&self) -> String {
        match self.bind {
            Bind::Loopback => "127.0.0.1".to_string(),
            Bind::All => "0.0.0.0".to_string(),
            // Note: Java's `bindAddress == null` branch is unrepresentable for String; only
            // blankness is left, checked with Java's isBlank rule.
            Bind::Specific => {
                if java_is_blank(&self.bind_address) {
                    "0.0.0.0".to_string()
                } else {
                    self.bind_address.clone()
                }
            }
        }
    }

    /// "127.0.0.1:8080", as the reference labels a listener.
    pub fn interface_label(&self) -> String {
        format!("{}:{}", self.bind_host(), self.port)
    }

    pub fn redirect_label(&self) -> String {
        // Note: Java's `redirectHost == null` branch is unrepresentable for String; only
        // blankness is left, checked with Java's isBlank rule.
        if java_is_blank(&self.redirect_host) {
            return String::new();
        }
        format!(
            "{}{}",
            self.redirect_host,
            if self.redirect_port > 0 {
                format!(":{}", self.redirect_port)
            } else {
                String::new()
            }
        )
    }

    /// How the certificate choice reads in the listeners table.
    pub fn cert_label(&self) -> String {
        match self.cert {
            Cert::SelfSigned => "Self-signed".to_string(),
            Cert::PerHost => "Per-host".to_string(),
            // Note: Java's `certHostname == null` branch is unrepresentable for String; only
            // blankness is left, checked with Java's isBlank rule.
            Cert::SpecificHostname => {
                if java_is_blank(&self.cert_hostname) {
                    "Specific hostname".to_string()
                } else {
                    self.cert_hostname.clone()
                }
            }
            Cert::Custom => "Custom".to_string(),
        }
    }

    /// How the protocol choice reads in the listeners table.
    pub fn tls_label(&self) -> String {
        // Note: Java's `tlsProtocols == null` branch is unrepresentable for String; only
        // blankness is left, checked with Java's isBlank rule.
        if java_is_blank(&self.tls_protocols) {
            "Default".to_string()
        } else {
            self.tls_protocols.clone()
        }
    }

    pub fn copy(&self) -> ProxyListener {
        let mut c = ProxyListener::new_with_port(self.port);
        c.running = self.running;
        c.bind = self.bind;
        c.bind_address = self.bind_address.clone();
        c.invisible = self.invisible;
        c.redirect_host = self.redirect_host.clone();
        c.redirect_port = self.redirect_port;
        c.force_tls = self.force_tls;
        c.cert = self.cert;
        c.cert_hostname = self.cert_hostname.clone();
        c.cert_file = self.cert_file.clone();
        c.cert_password = self.cert_password.clone();
        c.tls_protocols = self.tls_protocols.clone();
        c.http2 = self.http2;
        c
    }
}

// Note: Java's String.isBlank() trims Character.isWhitespace code points; char::is_whitespace
// is the close but different Unicode White_Space set, so the Java set is spelled out.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}
