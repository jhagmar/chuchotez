//! DM expire_at follows local disappear_after.

use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{ConversationPrefs, NotificationPrivacy};

#[test]
fn dm_expire_at_uses_local_disappear_after() {
    let mut pair = established_pair();
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            pair.ada_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(60),
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("ada prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let sent = pair
        .engine
        .send_text(pair.bob, &pair.rng, pair.bob_ids, "hi", None)
        .expect("bob");
    let expire = sent
        .state
        .bodies()
        .into_iter()
        .find_map(|body| match body.payload {
            TxPayload::Text(text) if text.body == "hi" => Some(text.expire_at),
            _ => None,
        })
        .expect("text");
    assert_eq!(
        expire, None,
        "expire_at is nil when local disappear_after is nil"
    );
}
