//! Cross-platform OS process enumeration and descendant PID tree resolution.
//!
//! Uses `sysinfo 0.40` (already bundled) with zero new dependencies to track a root
//! process and all of its direct and transitive child processes for TUN traffic filtering.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessDto {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub child_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTreeSnapshotDto {
    pub root_pid: u32,
    pub root_name: Option<String>,
    pub alive: bool,
    pub include_children: bool,
    pub pids: Vec<u32>,
    pub child_count: usize,
}

pub fn build_children_map(rows: &[(u32, Option<u32>)]) -> HashMap<u32, Vec<u32>> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(pid, ppid) in rows {
        if let Some(parent) = ppid {
            if parent != pid {
                children.entry(parent).or_default().push(pid);
            }
        }
    }
    children
}

/// BFS over `edges` starting at `root_pid` with cycle protection.
/// Returns sorted unique PIDs always containing `root_pid`.
pub fn collect_descendant_pids(root_pid: u32, edges: &HashMap<u32, Vec<u32>>) -> Vec<u32> {
    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);

    while let Some(curr) = queue.pop_front() {
        if let Some(kids) = edges.get(&curr) {
            for &kid in kids {
                if visited.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }

    let mut out: Vec<u32> = visited.into_iter().collect();
    out.sort_unstable();
    out
}

pub fn list_running_processes() -> Result<Vec<RunningProcessDto>, String> {
    let mut sys = System::new().map_err(|e| format!("Failed initializing sysinfo: {e}"))?;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let mut rows: Vec<(u32, Option<u32>, String)> = Vec::with_capacity(sys.processes().len());
    let mut edge_rows: Vec<(u32, Option<u32>)> = Vec::with_capacity(sys.processes().len());
    for (pid, proc_) in sys.processes() {
        let p = pid.as_u32();
        let pp = proc_.parent().map(|x| x.as_u32());
        let name = proc_.name().to_string_lossy().to_string();
        rows.push((p, pp, name));
        edge_rows.push((p, pp));
    }
    let children_map = build_children_map(&edge_rows);

    let mut out: Vec<RunningProcessDto> = rows
        .into_iter()
        .map(|(pid, ppid, name)| {
            let child_count = collect_descendant_pids(pid, &children_map)
                .len()
                .saturating_sub(1);
            RunningProcessDto {
                pid,
                ppid,
                name,
                child_count,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.pid.cmp(&b.pid))
    });
    Ok(out)
}

pub fn resolve_process_tree(
    root_pid: u32,
    include_children: bool,
) -> Result<ProcessTreeSnapshotDto, String> {
    let mut sys = System::new().map_err(|e| format!("Failed initializing sysinfo: {e}"))?;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let root_proc = sys.process(Pid::from_u32(root_pid));
    let alive = root_proc.is_some();
    let root_name = root_proc.map(|p| p.name().to_string_lossy().to_string());

    let pids = if include_children {
        let edge_rows: Vec<(u32, Option<u32>)> = sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.parent().map(|x| x.as_u32())))
            .collect();
        let children_map = build_children_map(&edge_rows);
        collect_descendant_pids(root_pid, &children_map)
    } else {
        vec![root_pid]
    };

    let child_count = pids.len().saturating_sub(1);
    Ok(ProcessTreeSnapshotDto {
        root_pid,
        root_name,
        alive,
        include_children,
        pids,
        child_count,
    })
}

#[tauri::command]
pub async fn process_list_running() -> Result<Vec<RunningProcessDto>, String> {
    tauri::async_runtime::spawn_blocking(list_running_processes)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn process_resolve_tree(
    root_pid: u32,
    include_children: bool,
) -> Result<ProcessTreeSnapshotDto, String> {
    tauri::async_runtime::spawn_blocking(move || resolve_process_tree(root_pid, include_children))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_multilevel_descendants_and_handles_cycles() {
        let rows = vec![
            (100, Some(1)),
            (101, Some(100)),
            (102, Some(100)),
            (103, Some(101)),
            (104, Some(103)),
            (200, Some(1)),
            // Artificial cycle guard
            (100, Some(104)),
        ];
        let map = build_children_map(&rows);
        let pids = collect_descendant_pids(100, &map);
        assert_eq!(pids, vec![100, 101, 102, 103, 104]);

        let leaf_pids = collect_descendant_pids(200, &map);
        assert_eq!(leaf_pids, vec![200]);
    }

    #[test]
    fn resolves_live_current_process_tree() {
        let me = std::process::id();
        let snap = resolve_process_tree(me, true).expect("resolve self tree");
        assert!(snap.alive);
        assert!(snap.pids.contains(&me));
        assert_eq!(snap.root_pid, me);

        let solo = resolve_process_tree(me, false).expect("resolve solo");
        assert_eq!(solo.pids, vec![me]);
        assert_eq!(solo.child_count, 0);
    }
}
