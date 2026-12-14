use std::fmt;
use std::sync::{Arc, Mutex};

use crate::core::http_service::HttpService;
use crate::core::log_entry::LogEntry;

// Note: Rust has no nested type declarations; Java's SiteMap.Node is this module-level type.
// Node references are shared exactly as Java references are, and the mutex provides the interior
// mutability of its public fields. Both LinkedHashMaps are vectors of pairs: replacing a value
// leaves its key in place, while new keys are appended in insertion order.
pub struct Node {
    pub label: String,
    pub is_host: bool,
    pub service: Option<HttpService>,
    pub path: String,
    pub entry: Option<Arc<LogEntry>>,
    pub children: Vec<(String, Arc<Mutex<Node>>)>,

    // Deduplicated: key = method + " " + pathAndQuery -> latest exchange.
    entry_map: Vec<(String, Arc<LogEntry>)>,
}

impl Node {
    fn new(label: String, is_host: bool) -> Node {
        Node {
            label,
            is_host,
            service: None,
            path: String::new(),
            entry: None,
            children: Vec::new(),
            entry_map: Vec::new(),
        }
    }

    fn put(&mut self, e: &Arc<LogEntry>) -> Option<Arc<LogEntry>> {
        let key = SiteMap::key(e);
        match self.entry_map.iter_mut().find(|(k, _)| k == &key) {
            Some((_, previous)) => Some(std::mem::replace(previous, e.clone())),
            None => {
                self.entry_map.push((key, e.clone()));
                None
            }
        }
    }

    /// The deduplicated entries at or below this node.
    pub fn entries(&self) -> Vec<Arc<LogEntry>> {
        self.entry_map.iter().map(|(_, e)| e.clone()).collect()
    }
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label)
    }
}

/// A deduplicated structural view of observed traffic.
///
/// Unlike the proxy history (which keeps every exchange), the site map keeps one
/// entry per unique method + URL (path and query). Re-requesting the same URL
/// updates the existing entry with the latest request and response rather than
/// adding a duplicate. Different query values are different entries.
pub struct SiteMap {
    root: Arc<Mutex<Node>>,

    /// Items known only from a link in a response: in the map, but never requested.
    // Note: Collections.newSetFromMap(new IdentityHashMap<>()) is a vector searched by
    // LogEntry identity; insertion into the set is a push only when that identity is absent.
    linked: Mutex<Vec<Arc<LogEntry>>>,

    // Note: Java's synchronized methods share this instance monitor. The tree nodes retain
    // their own locks because root() exposes their references just as Java exposes its Node fields.
    monitor: Mutex<()>,
}

// Note: javax.swing.tree.DefaultMutableTreeNode is represented by the node and child list
// needed here, retaining the same user object and child insertion order.
pub struct DefaultMutableTreeNode {
    pub user_object: Arc<Mutex<Node>>,
    pub children: Vec<DefaultMutableTreeNode>,
}

impl DefaultMutableTreeNode {
    pub fn new(user_object: Arc<Mutex<Node>>) -> DefaultMutableTreeNode {
        DefaultMutableTreeNode {
            user_object,
            children: Vec::new(),
        }
    }

    pub fn add(&mut self, child: DefaultMutableTreeNode) {
        self.children.push(child);
    }
}

impl SiteMap {
    pub fn new() -> SiteMap {
        SiteMap {
            root: Arc::new(Mutex::new(Node::new(String::new(), false))),
            linked: Mutex::new(Vec::new()),
            monitor: Mutex::new(()),
        }
    }

    pub(super) fn key(e: &LogEntry) -> String {
        format!("{} {}", e.method(), e.path_and_query())
    }

    /// True for an item that was found as a link and has not been requested.
    pub fn is_linked(&self, e: Option<&LogEntry>) -> bool {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let e = match e {
            Some(e) => e,
            None => return false,
        };
        self.linked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|linked| linked.identity() == e.identity())
    }

    /**
     * Add an item found as a link. It never displaces a real exchange: if the
     * URL is already in the map nothing happens. Returns whether it was added.
     */
    pub fn add_linked(&self, e: Arc<LogEntry>) -> bool {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        // Note: LogEntry's Rust service is non-nullable, so only hasRequest() remains.
        if !e.has_request() {
            return false;
        }
        let host = {
            let root = self.root.lock().unwrap_or_else(|e| e.into_inner());
            root.children
                .iter()
                .find(|(k, _)| k == &e.service().url())
                .map(|(_, n)| n.clone())
        };
        if let Some(host) = host {
            let host = host.lock().unwrap_or_else(|e| e.into_inner());
            if host.entry_map.iter().any(|(k, _)| k == &Self::key(&e)) {
                return false;
            }
        }
        {
            let mut linked = self.linked.lock().unwrap_or_else(|e| e.into_inner());
            if !linked
                .iter()
                .any(|linked| linked.identity() == e.identity())
            {
                linked.push(e.clone());
            }
        }
        // Note: Java reenters synchronized add() on this same monitor; std::sync::Mutex is
        // not reentrant, so the already-locked body is called directly.
        self.add_locked(e);
        true
    }

    pub fn root(&self) -> Arc<Mutex<Node>> {
        self.root.clone()
    }

    /**
     * Take a host, folder or item out of the map, with everything under it.
     * The folders above it stay, without the items that went. Returns whether
     * the node was in the map.
     */
    pub fn remove(&self, target: Option<&Arc<Mutex<Node>>>) -> bool {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut above = Vec::new();
        let target = match target {
            Some(target) => target,
            None => return false,
        };
        if Arc::ptr_eq(target, &self.root) || !Self::path(&self.root, target, &mut above) {
            return false;
        }
        let gone = {
            let target = target.lock().unwrap_or_else(|e| e.into_inner());
            let mut gone = target.entries();
            if let Some(e) = &target.entry {
                gone.push(e.clone());
            }
            gone
        };
        {
            let mut parent = above
                .last()
                .unwrap()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(i) = parent
                .children
                .iter()
                .position(|(_, n)| Arc::ptr_eq(n, target))
            {
                parent.children.remove(i);
            }
        }
        for a in above {
            let mut a = a.lock().unwrap_or_else(|e| e.into_inner());
            for e in &gone {
                let key = Self::key(e);
                if let Some(i) = a
                    .entry_map
                    .iter()
                    .position(|(k, v)| k == &key && v.identity() == e.identity())
                {
                    a.entry_map.remove(i);
                }
                if a.entry
                    .as_ref()
                    .map(|entry| entry.identity() == e.identity())
                    .unwrap_or(false)
                {
                    a.entry = None;
                }
            }
        }
        let mut linked = self.linked.lock().unwrap_or_else(|e| e.into_inner());
        for e in gone {
            if let Some(i) = linked
                .iter()
                .position(|linked| linked.identity() == e.identity())
            {
                linked.remove(i);
            }
        }
        true
    }

    /// Fill `above` with the nodes from `from` down to the parent of `target`.
    fn path(
        from: &Arc<Mutex<Node>>,
        target: &Arc<Mutex<Node>>,
        above: &mut Vec<Arc<Mutex<Node>>>,
    ) -> bool {
        above.push(from.clone());
        let children: Vec<_> = from
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .children
            .iter()
            .map(|(_, c)| c.clone())
            .collect();
        for c in children {
            if Arc::ptr_eq(&c, target) || Self::path(&c, target, above) {
                return true;
            }
        }
        above.pop();
        false
    }

    /// Most folder levels a path gets in the tree; anything deeper is folded into the last one.
    pub(crate) const MAX_DEPTH: usize = 64;

    pub fn add(&self, e: Arc<LogEntry>) {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        self.add_locked(e);
    }

    // Note: The body of synchronized add(), shared with addLinked() while it holds the same
    // non-reentrant Rust monitor.
    fn add_locked(&self, e: Arc<LogEntry>) {
        // Note: LogEntry's Rust service is non-nullable, so only hasRequest() remains.
        if !e.has_request() {
            return;
        }
        if e.off_site_map() {
            return;
        }
        let host_key = e.service().url();
        let host = {
            let mut root = self.root.lock().unwrap_or_else(|e| e.into_inner());
            match root.children.iter().position(|(k, _)| k == &host_key) {
                Some(i) => root.children[i].1.clone(),
                None => {
                    let mut n = Node::new(e.service().url(), true);
                    n.service = Some(HttpService::new(
                        e.service().host().to_string(),
                        e.service().port(),
                        e.service().secure(),
                    ));
                    let n = Arc::new(Mutex::new(n));
                    root.children.push((host_key, n.clone()));
                    n
                }
            }
        };
        let before = host.lock().unwrap_or_else(|e| e.into_inner()).put(&e);
        if let Some(before) = before {
            if before.identity() != e.identity() {
                self.linked
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|linked| linked.identity() != before.identity());
            }
        }

        let path = e.request_path();
        let parts: Vec<_> = path.split('/').collect();
        let mut cur = host;
        let mut acc = String::new();
        let mut depth = 0usize;
        let mut i = 0usize;
        while i < parts.len() {
            let mut p = parts[i].to_string();
            if p.is_empty() {
                i += 1;
                continue;
            }
            depth += 1;
            if depth == Self::MAX_DEPTH {
                // A path this deep is folded into one last node named by the rest of the path,
                // so the tree stays shallow (the tree code recurses once per level).
                let mut rest = p;
                for j in i + 1..parts.len() {
                    if parts[j].is_empty() {
                        continue;
                    }
                    rest.push('/');
                    rest.push_str(parts[j]);
                }
                p = rest;
                i = parts.len();
            }
            acc.push('/');
            acc.push_str(&p);
            let seg = p;
            let child = {
                let mut cur_node = cur.lock().unwrap_or_else(|e| e.into_inner());
                match cur_node.children.iter().position(|(k, _)| k == &seg) {
                    Some(i) => cur_node.children[i].1.clone(),
                    None => {
                        let mut n = Node::new(seg.clone(), false);
                        n.service = Some(HttpService::new(
                            e.service().host().to_string(),
                            e.service().port(),
                            e.service().secure(),
                        ));
                        n.path = acc.clone();
                        let n = Arc::new(Mutex::new(n));
                        cur_node.children.push((seg, n.clone()));
                        n
                    }
                }
            };
            child.lock().unwrap_or_else(|e| e.into_inner()).put(&e);
            cur = child;
            i += 1;
        }
        cur.lock().unwrap_or_else(|e| e.into_inner()).entry = Some(e.clone());

        // Parameterised requests branch under the endpoint, so /x?a=1 and
        // /x?a=2 are distinct children of x (each query variant is its own node).
        let query = e.request_query();
        // Note: LogEntry.requestQuery() is non-nullable in Rust, so only the empty check is
        // needed.
        if !query.is_empty() {
            let ckey = format!("?{} {}", e.method(), query);
            let pchild = {
                let mut cur_node = cur.lock().unwrap_or_else(|e| e.into_inner());
                match cur_node.children.iter().position(|(k, _)| k == &ckey) {
                    Some(i) => cur_node.children[i].1.clone(),
                    None => {
                        let mut n = Node::new(format!("?{}", query), false);
                        n.service = Some(HttpService::new(
                            e.service().host().to_string(),
                            e.service().port(),
                            e.service().secure(),
                        ));
                        n.path = cur_node.path.clone();
                        let n = Arc::new(Mutex::new(n));
                        cur_node.children.push((ckey, n.clone()));
                        n
                    }
                }
            };
            let mut pchild_node = pchild.lock().unwrap_or_else(|e| e.into_inner());
            pchild_node.put(&e);
            pchild_node.entry = Some(e);
        }
    }

    pub fn to_tree_node(&self) -> DefaultMutableTreeNode {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut r = DefaultMutableTreeNode::new(self.root.clone());
        let hosts: Vec<_> = self
            .root
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .children
            .iter()
            .map(|(_, host)| host.clone())
            .collect();
        for host in hosts {
            self.add_children(&mut r, &host);
        }
        r
    }

    fn add_children(&self, parent: &mut DefaultMutableTreeNode, node: &Arc<Mutex<Node>>) {
        let tn = DefaultMutableTreeNode::new(node.clone());
        parent.add(tn);
        let children: Vec<_> = node
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .children
            .iter()
            .map(|(_, c)| c.clone())
            .collect();
        let tn = parent.children.last_mut().unwrap();
        for c in children {
            self.add_children(tn, &c);
        }
    }

    pub fn clear(&self) {
        let _guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
        self.root
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .children
            .clear();
        self.linked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}
