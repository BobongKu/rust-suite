use std::collections::HashSet;

use regex::Regex;

use rustsuite_core::intruder::sqli::probe::MAX_DELAY_SECONDS;
use rustsuite_core::intruder::sqli::sql_catalogue::SqlCatalogue;
use rustsuite_core::intruder::sqli::technique::Technique;

#[test]
fn six_databases_load_with_unique_ids_and_titles() {
    let c = SqlCatalogue::standard();
    assert_eq!(c.databases().len(), 6, "generic and five databases");
    let mut ids = HashSet::new();
    let mut titles = HashSet::new();
    for d in c.databases() {
        ids.insert(d.id.clone());
        titles.insert(d.title.clone());
    }
    assert_eq!(ids.len(), 6, "ids");
    assert_eq!(titles.len(), 6, "titles");
}

#[test]
fn every_payload_is_a_detection_and_nothing_more() {
    let c = SqlCatalogue::standard();
    let forbidden = Regex::new(
        "(?i-u);|\\bunion\\b|\\bdrop\\b|\\binsert\\b|\\bupdate\\b|\\bdelete\\b|\\bcreate\\b|\\balter\\b|\\bexec\\b|xp_|information_schema|load_file|outfile|@@version|\\bversion\\s*\\(|\\bsys\\.|pg_read|utl_http|\\bpassword\\b|\\buser\\s*\\(",
    )
    .unwrap();
    for d in c.databases() {
        for p in &d.probes {
            assert!(
                !forbidden.is_match(&p.text),
                "{}: a payload goes past detection: {}",
                d.id,
                p.text
            );
            assert!(
                p.delay_seconds <= MAX_DELAY_SECONDS,
                "{}: delay of {}",
                d.id,
                p.text
            );
            assert!(
                p.text.chars().all(|ch| (ch as u32) < 128),
                "{}: ASCII only: {}",
                d.id,
                p.text
            );
        }
    }
}

#[test]
fn each_database_names_itself_in_its_errors_and_has_probes_of_its_own() {
    let c = SqlCatalogue::standard();
    for d in c.databases() {
        assert!(!d.signatures.is_empty(), "{} has error signatures", d.id);
        assert!(!d.probes.is_empty(), "{} has probes", d.id);
    }
}

#[test]
fn the_lists_run_any_database_each_database_alphabetically_then_all() {
    let c = SqlCatalogue::standard();
    let lists = c.lists();
    assert_eq!(lists.len(), 7, "any, five, all");
    assert!(
        lists[0].name.starts_with("SQL injection for any database"),
        "first: {}",
        lists[0].name
    );
    assert!(
        lists[6].name.starts_with("SQL injection for all databases"),
        "last: {}",
        lists[6].name
    );
    let middle: Vec<String> = lists[1..6]
        .iter()
        .map(|l| l.name.to_lowercase())
        .collect();
    let mut sorted = middle.clone();
    sorted.sort();
    assert_eq!(middle, sorted, "alphabetical");
}

#[test]
fn the_any_database_list_has_no_delays_and_a_database_list_holds_the_generic_payloads_and_its_own() {
    let c = SqlCatalogue::standard();
    let lists = c.lists();
    let any = &lists[0];
    for payload in any.items() {
        for p in c.probes_for(&payload) {
            assert!(
                p.technique != Technique::Time,
                "a delay in the any list: {}",
                payload
            );
        }
    }
    let mysql = lists
        .iter()
        .find(|l| l.name.contains("MySQL"))
        .expect("MySQL list");
    let any_items = any.items();
    for item in &any_items {
        assert!(
            mysql.items().contains(item),
            "the generic payloads are in it"
        );
    }
    assert!(
        mysql.items().len() > any_items.len(),
        "and its own besides"
    );
}

#[test]
fn a_list_runs_from_the_most_likely_payload_to_the_least() {
    let c = SqlCatalogue::standard();
    for l in c.lists() {
        let mut last = 0;
        for p in &l.probes {
            assert!(
                p.priority >= last,
                "{}: {} is out of order",
                l.name,
                p.text
            );
            last = p.priority;
        }
        assert_eq!(
            l.probes[0].priority, 1,
            "{} starts with a priority 1 payload",
            l.name
        );
    }
}

#[test]
fn a_limit_keeps_the_best_payloads_and_never_splits_a_true_and_false_pair() {
    let c = SqlCatalogue::standard();
    for l in c.lists() {
        let all = l.items();
        assert_eq!(
            l.items_limit(i32::MAX),
            all,
            "{}: no limit gives everything",
            l.name
        );
        for n in 1..=all.len() {
            let top = l.items_limit(n as i32);
            assert_eq!(
                top,
                all[..top.len()],
                "{}: {} is a prefix",
                l.name,
                n
            );
            assert!(
                top.len() >= n && top.len() <= n + 1,
                "{}: {} gave {}",
                l.name,
                n,
                top.len()
            );
            for p in &l.probes {
                if p.role.is_some() && top.contains(&p.text) {
                    for q in &l.probes {
                        if q.pair == p.pair && q.role != p.role {
                            assert!(
                                top.contains(&q.text),
                                "{}: {} splits the pair {}",
                                l.name,
                                n,
                                p.pair
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn all_databases_is_the_union_with_no_payload_twice() {
    let c = SqlCatalogue::standard();
    let lists = c.lists();
    let all = lists[6].items();
    assert_eq!(
        all.iter().collect::<HashSet<_>>().len(),
        all.len(),
        "no repeats"
    );
    for l in &lists {
        for item in l.items() {
            assert!(all.contains(&item), "{} is inside all", l.name);
        }
    }
}

#[test]
fn a_label_says_how_many_payloads_and_how_many_wait() {
    let c = SqlCatalogue::standard();
    let lists = c.lists();
    let mysql = lists
        .iter()
        .find(|l| l.name.contains("MySQL"))
        .expect("MySQL list");
    let with_wait = Regex::new(r".*\(\d+ payloads, \d+ wait 3 s\)").unwrap();
    assert!(with_wait.is_match(&mysql.name), "label: {}", mysql.name);
    let without = Regex::new(r".*\(\d+ payloads\)").unwrap();
    assert!(
        without.is_match(&lists[0].name),
        "no delays to name: {}",
        lists[0].name
    );
}

#[test]
fn probes_for_finds_a_payload_s_probes_and_nothing_for_an_unknown_one() {
    let c = SqlCatalogue::standard();
    let some = c.lists()[0].items()[0].clone();
    assert!(!c.probes_for(&some).is_empty(), "a catalogue payload");
    assert!(
        c.probes_for("not a catalogue payload").is_empty(),
        "an unknown one"
    );
}

#[test]
fn every_boolean_probe_in_a_list_has_its_partner_in_the_same_list() {
    let c = SqlCatalogue::standard();
    for l in c.lists() {
        let in_list: HashSet<String> = l.items().into_iter().collect();
        for payload in l.items() {
            for p in c.probes_for(&payload) {
                if p.role.is_some() {
                    assert!(
                        c.databases().iter().flat_map(|d| d.probes.iter()).any(|q| {
                            q.pair == p.pair
                                && q.role != p.role
                                && in_list.contains(&q.text)
                        }),
                        "{}: no partner for {}",
                        l.name,
                        payload
                    );
                }
            }
        }
    }
}
