//! A duplicate handshake merge reseals the existing body at next_seq.

use super::support::invitee_ready;

#[test]
fn duplicate_handshake_ingest_reseals_persist() {
    let (mut engine, rng, invitee, writes, _) = invitee_ready();
    let first = engine
        .ingest_list(
            invitee,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let seq = first.state.next_seq;
    let again = engine
        .ingest_list(
            first.state,
            &rng,
            writes[0].0.clone(),
            writes[0].1,
            &writes.iter().map(|w| w.2.clone()).collect::<Vec<_>>(),
        )
        .expect("dup");
    assert!(
        !again.persist().is_empty(),
        "a duplicate merge reseals the existing body at next_seq"
    );
    assert!(again.state.next_seq.as_u64() > seq.as_u64());
}
