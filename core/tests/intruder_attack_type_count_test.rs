use rustsuite_core::intruder::attack_type::AttackType;

// Note: PayloadGenerator is not ported in this slot, so the exact value of its
// `int CAP = 100_000` (src/opensuite/intruder/PayloadGenerator.java:16) is pinned here.
// Replace with `rustsuite_core::intruder::payload_generator::CAP` once that class is ported.
const CAP: i32 = 100_000;

/// Tests the request count shown for an attack's payload sets.
#[test]
fn a_cluster_bomb_too_big_for_a_long_does_not_wrap_round_to_a_small_or_negative_count() {
    // Four positions, each with a full payload set (PayloadGenerator.CAP = 100,000): 10^20 requests.
    let cap = CAP;
    let n = AttackType::ClusterBomb.request_count(4, &[cap, cap, cap, cap]);
    // The true count (10^20) is beyond a long, so the only honest answer is to saturate.
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(n == i64::MAX, "4 x 100,000 payloads: got {}", n);
    let m = AttackType::ClusterBomb.request_count(
        8,
        &[cap, cap, cap, cap, cap, cap, cap, cap],
    );
    assert!(m == i64::MAX, "8 x 100,000 payloads: got {}", m);
}
