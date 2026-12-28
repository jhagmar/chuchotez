//! Group disappear_after is owner-only, including clearing it.

use super::support::{ack_all, group_live_pair, ingest_durable};
use crate::protocol::v1::{ConversationPrefs, ConversationRef, EngineError, NotificationPrivacy};

#[test]
fn non_owner_cannot_clear_group_disappear_after() {
    let (mut pair, gid) = group_live_pair();
    let owner_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let member_ids = ConversationRef {
        user_id: pair.ie_uid,
        identity_id: pair.ie_iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .set_conversation_prefs(
            pair.ada,
            &pair.rng,
            owner_ids,
            ConversationPrefs {
                read_receipts: true,
                online_visible: true,
                send_typing: true,
                disappear_after: Some(60),
                notification_privacy: NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("owner prefs")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let err = pair.engine.set_conversation_prefs(
        pair.bob.clone(),
        &pair.rng,
        member_ids,
        ConversationPrefs {
            read_receipts: true,
            online_visible: true,
            send_typing: true,
            disappear_after: None,
            notification_privacy: NotificationPrivacy::Name,
            wake: None,
        },
    );
    assert_eq!(
        err.unwrap_err(),
        EngineError::NotOwner,
        "group disappear_after is owner-only, including clearing it"
    );
    let (_, bob_pk, _) = super::support::signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let forged = crate::protocol::v1::Tag::from_bytes([0x77; 32]);
    pair.bob
        .insert_body(
            forged,
            crate::protocol::v1::payload::DurableBody {
                conversation_id: gid,
                hlc: crate::protocol::v1::payload::Hlc {
                    wall_ms: u64::MAX,
                    counter: 0,
                },
                payload: crate::protocol::v1::payload::TxPayload::Prefs(
                    crate::protocol::v1::OnWirePrefs {
                        read_receipts: true,
                        online_visible: true,
                        send_typing: true,
                        disappear_after: None,
                        wake: None,
                    },
                ),
            },
        )
        .expect("forged prefs");
    pair.bob
        .established_mut(gid)
        .expect("group")
        .chat_senders
        .insert(forged, crate::protocol::v1::Actor::signing(bob_pk));
    let expire = pair.engine.expire_at(&pair.bob, gid).expect("expire");
    let now = pair.bob.ticked.expect("tick");
    assert_eq!(
        expire.as_u64(),
        now.as_u64().saturating_add(60),
        "group disappear_after follows the owner TxPrefs"
    );
}
