use std::sync::{Arc, Mutex};

use chrono::{DateTime, Local};

use crate::core::log_entry::LogEntry;

const COLS: [&str; 18] = [
    "#", "Host", "Method", "URL", "Params", "Edited", "Status code",
    "Length", "MIME type", "Extension", "Title", "Notes", "TLS", "IP", "Time",
    "Cookies", "Start response timer", "Listener port",
];

/// Table model over the proxy history, with filtering.
// Note: Java extends Swing's AbstractTableModel. The UI stays frozen in this port, so the
// base class is not ported; the data and filtering are. The four fire* calls that tell a JTable
// its rows changed (fireTableRowsInserted, fireTableRowsUpdated, fireTableDataChanged) have no
// Rust counterpart and are noted where Java makes them.
pub struct HistoryModel {
    // Note: Java's synchronized methods share one monitor; one mutex holds the two lists
    // and the filter together, and the poisoned lock is recovered the way the other ports do.
    state: Mutex<State>,
    // Note: Java's SimpleDateFormat("HH:mm:ss d MMM yyyy") instance becomes its chrono
    // pattern, which chrono formats from directly. Java uses the default locale and zone;
    // chrono's %b is the English month name and Local is the system zone.
    fmt: &'static str,
    // Note: Java's nullable String is an Option here; None is the null tool filter.
    tool_filter: Option<String>,
}

struct State {
    // Note: Java stores LogEntry references. Arc carries the same shared identity the
    // proxy writes through and the table reads, so an entry updated elsewhere is seen here.
    all: Vec<Arc<LogEntry>>,
    shown: Vec<Arc<LogEntry>>,
    // Note: java.util.function.Predicate<LogEntry> → Fn(&LogEntry) -> bool. Send + Sync
    // keeps the model usable from the proxy and event threads, as Java's synchronized model is.
    filter: Box<dyn Fn(&LogEntry) -> bool + Send + Sync>,
}

/// The classes Java's getColumnClass returns, for java.lang.Class, which has no Rust type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnClass {
    Boolean,
    Integer,
    Long,
    String,
}

/// The values Java's getValueAt returns: java.lang.Object has no Rust type, so each of the
/// boxed classes Java hands back is a variant, and Java's null is Null.
#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Integer(i32),
    Long(i64),
    Boolean(bool),
    String(String),
    Null,
}

impl HistoryModel {
    pub fn new(tool_filter: Option<String>) -> HistoryModel {
        HistoryModel {
            state: Mutex::new(State {
                all: Vec::new(),
                shown: Vec::new(),
                filter: Box::new(|_| true),
            }),
            fmt: "%H:%M:%S %-d %b %Y",
            tool_filter,
        }
    }

    pub fn set_filter(&self, f: Option<Box<dyn Fn(&LogEntry) -> bool + Send + Sync>>) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.filter = match f {
                Some(f) => f,
                None => Box::new(|_| true),
            };
        }
        self.reapply();
    }

    pub fn add(&self, e: Arc<LogEntry>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tf) = &self.tool_filter {
            if tf != e.tool() {
                return;
            }
        }
        st.all.push(Arc::clone(&e));
        if (st.filter)(&e) {
            st.shown.push(e);
            // Note: Java fires fireTableRowsInserted(shown.size() - 1, shown.size() - 1).
        }
    }

    // Note: Java compares with equals, which LogEntry does not override, so identity is
    // the comparison; Arc::ptr_eq is that same identity.
    pub fn updated(&self, e: &Arc<LogEntry>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.shown.iter().any(|x| Arc::ptr_eq(x, e)) {
            // Note: Java fires fireTableRowsUpdated(i, i) for the row it found.
        } else if (st.filter)(e) && st.all.iter().any(|x| Arc::ptr_eq(x, e)) {
            Self::reapply_locked(&mut st);
        }
    }

    pub fn reapply(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::reapply_locked(&mut st);
    }

    // Note: Java's synchronized reapply() is reentered from updated/remove/reload on the
    // same monitor; Rust's Mutex is not reentrant, so the lock is taken in reapply() and the
    // callers that already hold it share this helper.
    fn reapply_locked(st: &mut State) {
        st.shown.clear();
        for e in &st.all {
            if (st.filter)(e) {
                st.shown.push(Arc::clone(e));
            }
        }
        // Note: Java fires fireTableDataChanged() here.
    }

    /// Replace the contents from a restored history in one go (one table event).
    pub fn reload(&self, entries: &[Arc<LogEntry>]) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.all.clear();
        for e in entries {
            let keep = match &self.tool_filter {
                None => true,
                Some(tf) => tf == e.tool(),
            };
            if keep {
                st.all.push(Arc::clone(e));
            }
        }
        Self::reapply_locked(&mut st);
    }

    pub fn clear(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.all.clear();
        st.shown.clear();
        // Note: Java fires fireTableDataChanged() here.
    }

    // Note: Java returns null for a row outside the table and the entry reference
    // otherwise; Option and an Arc clone carry the same two cases.
    pub fn at(&self, row: i32) -> Option<Arc<LogEntry>> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if row >= 0 && (row as usize) < st.shown.len() {
            Some(Arc::clone(&st.shown[row as usize]))
        } else {
            None
        }
    }

    pub fn remove(&self, e: &Arc<LogEntry>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = st.all.iter().position(|x| Arc::ptr_eq(x, e)) {
            st.all.remove(i);
        }
        Self::reapply_locked(&mut st);
    }

    // Note: Java's @Override getRowCount/getColumnCount override AbstractTableModel,
    // which is not ported; the overrides stay as plain model methods.
    pub fn get_row_count(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.shown.len() as i32
    }

    pub fn get_column_count(&self) -> i32 {
        COLS.len() as i32
    }

    // Note: Java returns the array's String; &'static str is the same immutable text.
    pub fn get_column_name(&self, c: i32) -> &'static str {
        COLS[c as usize]
    }

    pub fn get_column_class(&self, c: i32) -> ColumnClass {
        if c == 4 || c == 5 || c == 12 {
            return ColumnClass::Boolean;
        }
        if c == 0 {
            return ColumnClass::Integer;
        }
        if c == 16 {
            return ColumnClass::Long; // Duration, sorted numerically
        }
        ColumnClass::String
    }

    // Note: Java's @Override getValueAt overrides AbstractTableModel, which is not
    // ported; the override stays as a plain model method.
    pub fn get_value_at(&self, row: i32, col: i32) -> CellValue {
        let e = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(&st.shown[row as usize])
        };
        match col {
            0 => CellValue::Integer(e.number()),
            1 => CellValue::String(e.service().url()),
            2 => CellValue::String(e.method()),
            3 => CellValue::String(e.path_and_query()),
            4 => CellValue::Boolean(e.has_parameters()),
            5 => CellValue::Boolean(e.edited()),
            6 => CellValue::String(if e.status() == 0 { String::new() } else { e.status().to_string() }),
            7 => CellValue::String(if e.response_len() == 0 { String::new() } else { e.response_len().to_string() }),
            8 => CellValue::String(e.mime_type()),
            9 => CellValue::String(e.file_extension()),
            10 => CellValue::String(e.title()),
            // Note: LogEntry stores "" for a null notes/cookies, so Java's null check is
            // already the empty string.
            11 => CellValue::String(e.notes()),
            12 => CellValue::Boolean(e.service().secure()),
            13 => CellValue::String(e.remote_ip()),
            14 => CellValue::String(DateTime::<Local>::from(e.time()).format(self.fmt).to_string()),
            15 => CellValue::String(e.cookies()),
            16 => {
                if e.duration_millis() <= 0 {
                    CellValue::Null
                } else {
                    CellValue::Long(e.duration_millis())
                }
            }
            17 => CellValue::String(if e.listener_port() == 0 { String::new() } else { e.listener_port().to_string() }),
            _ => CellValue::String(String::new()),
        }
    }
}
