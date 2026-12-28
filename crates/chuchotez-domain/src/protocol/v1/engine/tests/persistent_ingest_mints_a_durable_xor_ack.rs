//! Persistent ingest posts a durable PacketXorAck.

use super::support::{ack_all, established_pair, ingest_durable};

#[test]
fn persistent_ingest_mints_a_durable_xor_ack() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hi", None)
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let acks = pair.engine.poll(&pair.bob).expect("bp").write_durable;
    assert!(
        !acks.is_empty(),
        "ingest from a DurableChannel posts a Persistent ack so the sender can fold"
    );
}
