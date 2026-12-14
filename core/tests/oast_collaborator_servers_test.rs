use rustsuite_core::oast::collaborator::Collaborator;

#[test]
fn with_no_server_set_the_public_ones_are_tried_in_turn() {
    let tried = Collaborator::servers_to_try(Some(""));
    assert_eq!(tried[0], Collaborator::DEFAULT_SERVER, "the usual one first");
    assert!(tried.len() > 1, "and others after it");
    assert_eq!(
        Collaborator::servers_to_try(None).len(),
        tried.len(),
        "nothing set is the same as blank"
    );
}

#[test]
fn a_public_server_that_is_set_goes_first_the_others_stay_behind_it() {
    let tried = Collaborator::servers_to_try(Some("https://oast.fun/"));
    assert_eq!(tried[0], "https://oast.fun", "the chosen one first");
    assert_eq!(
        tried.len(),
        Collaborator::PUBLIC_SERVERS.len(),
        "none tried twice"
    );
}

#[test]
fn a_server_of_the_testers_own_is_the_only_one_tried() {
    let tried = Collaborator::servers_to_try(Some("https://oast.internal.example"));
    assert_eq!(
        tried.len(),
        1,
        "payloads never go to a server the tester did not choose"
    );
    assert_eq!(
        tried[0], "https://oast.internal.example",
        "their server"
    );
}
