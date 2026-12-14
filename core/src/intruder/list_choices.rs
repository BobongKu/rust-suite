//! What the "Add from list" chooser offers: the built-in lists, or the text files of the user's folder,
//! then the SQL injection lists. It builds rows and knows nothing of Swing, so the panel only shows them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::sqli::sql_catalogue::SqlCatalogue;

/// One row of the chooser. `items` gives the first n payloads of the list; a row that adds nothing
/// (the first, a header) has none. `warns` asks the panel to show the detection note.
// Note: Java's IntFunction<String[]> closure captures references; Rust stores an owned Arc
// closure so the rows can outlive the call that built them.
pub struct Choice {
    pub name: String,
    pub items: Option<Arc<dyn Fn(i32) -> Vec<String> + Send + Sync>>,
    pub warns: bool,
}

impl Choice {
    fn row(name: &str) -> Self {
        Self {
            name: name.to_string(),
            items: None,
            warns: false,
        }
    }

    pub fn adds(&self) -> bool {
        self.items.is_some()
    }
}

/// The row the chooser rests on.
pub const FIRST_ROW: &str = "Add from list...";

/// The header row above the SQL injection lists.
pub const SQL_HEADER: &str = "SQL injection detection";

const BUILT_IN_NAMES: [&str; 7] = [
    "Short words",
    "Common directories",
    "Common filenames",
    "HTTP methods",
    "Fuzzing - quick",
    "Numbers 0-99",
    "User agents",
];

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn built_in() -> [Vec<String>; 7] {
    [
        strs(&["a", "b", "c", "d", "e", "f", "g", "test", "foo", "bar"]),
        strs(&[
            "admin", "api", "assets", "backup", "cgi-bin", "config", "css", "images", "js",
            "logs", "private", "public", "static", "tmp", "uploads",
        ]),
        strs(&[
            "index.html",
            "index.php",
            "login.php",
            "admin.php",
            "config.php",
            "web.config",
            ".env",
            ".git/HEAD",
            "robots.txt",
            "sitemap.xml",
            "backup.zip",
        ]),
        strs(&[
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
        ]),
        strs(&[
            "'", "\"", "<script>", "../", "..\\", "%00", "${7*7}", "{{7*7}}", "|id", ";id",
            "`id`",
        ]),
        numbers(),
        strs(&[
            "Mozilla/5.0",
            "curl/8.5.0",
            "python-requests/2.31.0",
            "Googlebot/2.1",
            "Wget/1.21",
        ]),
    ]
}

fn numbers() -> Vec<String> {
    (0..100).map(|i| i.to_string()).collect()
}

/// The rows: the first row, then the built-in lists or the text files of `custom_dir` when there is one,
/// then the header and the SQL injection lists of `sql`.
pub fn offered(custom_dir: Option<&Path>, sql: &SqlCatalogue) -> Vec<Choice> {
    let mut out = vec![Choice::row(FIRST_ROW)];
    let custom = custom_dir.filter(|d| d.is_dir());
    if let Some(dir) = custom {
        let mut found: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                // Note: Java's File.isHidden() asks the platform; on Unix a dot name is hidden,
                // which is the case this chooser's user folder relies on.
                let hidden = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'));
                if path.is_file() && !hidden {
                    found.push(path);
                }
            }
        }
        found.sort();
        for f in found {
            let name = strip_list_suffix(
                f.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default(),
            );
            let path = f.clone();
            out.push(Choice {
                name,
                items: Some(Arc::new(move |n| first(&read(&path), n))),
                warns: false,
            });
        }
    } else {
        let built = built_in();
        for (i, name) in BUILT_IN_NAMES.iter().enumerate() {
            let items = built[i].clone();
            out.push(Choice {
                name: name.to_string(),
                items: Some(Arc::new(move |n| first(&items, n))),
                warns: false,
            });
        }
    }
    out.push(Choice::row(SQL_HEADER));
    for l in sql.lists() {
        let l = l.clone();
        let name = l.name.clone();
        out.push(Choice {
            name,
            items: Some(Arc::new(move |n| l.items_limit(n))),
            warns: true,
        });
    }
    out
}

fn strip_list_suffix(name: &str) -> String {
    for suffix in [".txt", ".lst", ".list"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    name.to_string()
}

fn read(path: &Path) -> Vec<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => text.lines().map(str::to_string).collect(),
        Err(e) => panic!("{}", e),
    }
}

fn first(items: &[String], n: i32) -> Vec<String> {
    if n < 0 {
        panic!("the count must not be negative");
    }
    let n = n as usize;
    if n >= items.len() {
        items.to_vec()
    } else {
        items[..n].to_vec()
    }
}
