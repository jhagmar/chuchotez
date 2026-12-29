//! The next packet after a durable XOR-ack still opens.

use super::support::{ack_all, established_pair_with_ephemeral, ingest_durable};
use crate::protocol::v1::{ChatItem, Conversation};

#[test]
fn durable_xor_ack_steps_the_send_chain() {
    let mut pair = established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "from-ada", None)
        .expect("ada")
        .state;
    let live = pair.ada.eph_writes.clone();
    pair.ada.eph_writes.clear();
    for write in live {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("bob-live")
            .state;
    }
    let bob_acks = pair.engine.poll(&pair.bob).expect("acks").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_acks);
    pair.bob.eph_writes.clear();
    pair.bob = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "from-bob", None)
        .expect("bob")
        .state;
    let bob_live = pair.bob.eph_writes.clone();
    for write in bob_live {
        if let Ok(ok) = pair.engine.ingest_ephemeral_packet(
            pair.ada.clone(),
            &pair.rng,
            write.channel,
            write.tag,
            &write.body,
        ) {
            pair.ada = ok.state;
        }
    }
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q")
    {
        Conversation::DirectMessage(dm) => {
            assert!(
                dm.messages.iter().any(|item| matches!(
                    &item.item,
                    ChatItem::Text(text) if text.body == "from-bob"
                )),
                "the next packet after a durable XOR-ack still opens"
            );
        }
        other => panic!("{other:?}"),
    }
}
