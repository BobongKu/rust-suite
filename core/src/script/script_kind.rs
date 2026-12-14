//! What a library script does. Everything that differs from one kind to another is here: the
//! signature a script is the body of, the interface the compiler makes of it, its folder, and the
//! letter that keeps one kind's compiled classes apart from another's. Making a new kind runnable
//! is one more line, with the interface its scripts implement.

use std::any::TypeId;
use std::path::{Path, PathBuf};

use crate::script::check_fn::CheckFn;
use crate::script::custom_action_fn::CustomActionFn;
use crate::script::filter_fn::FilterFn;
use crate::script::table_column_fn::TableColumnFn;

/// What a library script does.
// Note: Java enum constants are immutable singletons; Clone/Copy/PartialEq/Eq give the same
// value use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptKind {
    Filter,
    CustomAction,
    ScanCheck,
    TableColumn,
}

impl ScriptKind {
    // Note: Java's ScriptKind.values() has no Rust counterpart; ALL is that list in that
    // order.
    pub const ALL: [ScriptKind; 4] = [
        ScriptKind::Filter,
        ScriptKind::CustomAction,
        ScriptKind::ScanCheck,
        ScriptKind::TableColumn,
    ];

    // Note: Java's enum constructor initialises label, signature, function and prefix; a Rust
    // enum has no per-variant constructor, so each of those fields is the accessor below, in that
    // order, and Java's `k.label` is `k.label()`.
    pub fn label(&self) -> &'static str {
        match self {
            ScriptKind::Filter => "Filter",
            ScriptKind::CustomAction => "Custom action",
            ScriptKind::ScanCheck => "Custom scan check",
            ScriptKind::TableColumn => "Custom column",
        }
    }

    pub fn signature(&self) -> &'static str {
        match self {
            ScriptKind::Filter => {
                "boolean matches(HttpRequestResponse requestResponse, Utilities utilities)"
            }
            ScriptKind::CustomAction => {
                "void action(HttpRequestResponse requestResponse, Utilities utilities)"
            }
            ScriptKind::ScanCheck => {
                "List<Issue> check(HttpRequestResponse base, Utilities utilities)"
            }
            ScriptKind::TableColumn => {
                "Object column(HttpRequestResponse requestResponse, Utilities utilities)"
            }
        }
    }

    /// The interface a script of this kind is compiled to implement.
    // Note: java.lang.Class has no Rust type; std::any::TypeId is the same identity, so
    // FilterFn.class is TypeId::of::<dyn FilterFn>() and Java's null function is None.
    pub(crate) fn function(&self) -> Option<TypeId> {
        match self {
            ScriptKind::Filter => Some(TypeId::of::<dyn FilterFn>()),
            ScriptKind::CustomAction => Some(TypeId::of::<dyn CustomActionFn>()),
            ScriptKind::ScanCheck => Some(TypeId::of::<dyn CheckFn>()),
            ScriptKind::TableColumn => Some(TypeId::of::<dyn TableColumnFn>()),
        }
    }

    /// Starts the name of every class compiled for this kind, and so also its cache key.
    // Note: its only Java caller, ScriptCompiler, is not ported yet, so it is kept unread.
    #[allow(dead_code)]
    pub(crate) fn prefix(&self) -> &'static str {
        match self {
            ScriptKind::Filter => "F",
            ScriptKind::CustomAction => "S",
            ScriptKind::ScanCheck => "K",
            ScriptKind::TableColumn => "T",
        }
    }

    // Note: Java's implicit Enum.name() is not implicit in Rust; this is the same constant
    // name, which of() and dir() read.
    pub fn name(&self) -> &'static str {
        match self {
            ScriptKind::Filter => "FILTER",
            ScriptKind::CustomAction => "CUSTOM_ACTION",
            ScriptKind::ScanCheck => "SCAN_CHECK",
            ScriptKind::TableColumn => "TABLE_COLUMN",
        }
    }

    /// True when scripts of this kind can be compiled and run.
    pub fn runnable(&self) -> bool {
        self.function().is_some()
    }

    /// The name of the method a script of this kind is the body of ("check").
    // Note: its only Java caller, ScriptCompiler, is not ported yet, so it is kept unread.
    // Note: Java's substring/indexOf throw on a signature without '('; every literal above
    // has one, so the panic here is that same failure.
    #[allow(dead_code)]
    pub fn entry(&self) -> &'static str {
        let signature = self.signature();
        let head = &signature[..signature.find('(').unwrap()];
        match head.rfind(' ') {
            Some(i) => &head[i + 1..],
            None => head,
        }
    }

    /// The kind with this label or name, or FILTER when there is none.
    // Note: Java's String.equalsIgnoreCase folds Unicode; eq_ignore_ascii_case folds ASCII
    // only. The labels and names here are ASCII.
    pub fn of(label: &str) -> ScriptKind {
        for k in ScriptKind::ALL {
            if k.label().eq_ignore_ascii_case(label) || k.name().eq_ignore_ascii_case(label) {
                return k;
            }
        }
        ScriptKind::Filter
    }

    /// The folder name of this kind under the library root.
    // Note: Java's String.toLowerCase() folds in the default locale; Rust's to_lowercase()
    // does not. The constant names above are ASCII, where the two agree.
    pub fn dir(&self) -> String {
        self.name().to_lowercase().replace('_', "-")
    }

    /// The folder of this kind under `root`.
    // Note: Java overloads dir() and dir(Path); Rust has no overloading, so the one-argument
    // form is dir_at.
    pub fn dir_at(&self, root: &Path) -> PathBuf {
        root.join(self.dir())
    }

    /// The script library: one folder for each kind, in the user's home.
    // Note: JDK `System.getProperty("user.home", ".")` has no std equivalent; HOME (or
    // USERPROFILE on Windows) is the same directory, with "." when neither is set.
    pub fn root() -> PathBuf {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".opensuite").join("scripts")
    }
}
