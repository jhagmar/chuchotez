use super::support::{ack_all, established_pair, ingest_durable};
use crate::protocol::v1::{Conversation, EngineError, GroupEnd, GroupQuery};

fn webp() -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0..4].copy_from_slice(b"RIFF");
    b[8..12].copy_from_slice(b"WEBP");
    b
}

#[test]
fn fold_restores_chat_senders() {
    let mut pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "hello", None)
        .expect("send");
    pair.ada = sent.state;
    pair.ada.persist_log.clear();
    pair.ada.cover_last_acks();
    let folded = pair.engine.fold(pair.ada.clone()).expect("fold");
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("apply");
    let view = pair
        .engine
        .get_conversation(&restored, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("view");
    let Conversation::DirectMessage(dm) = view else {
        panic!("dm");
    };
    let item = dm.messages.last().expect("msg");
    assert_ne!(
        item.sender,
        crate::protocol::v1::Actor::handshake(),
        "reload keeps the chat sender"
    );
}

#[test]
fn fold_restores_eph_recv_after_live_packets() {
    let mut pair = super::support::established_pair_with_ephemeral();
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "live", None)
        .expect("send")
        .state;
    for write in pair.ada.eph_writes.clone() {
        pair.bob = pair
            .engine
            .ingest_ephemeral_packet(pair.bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("eph")
            .state;
    }
    pair.bob.persist_log.clear();
    pair.bob.cover_last_acks();
    let folded = pair.engine.fold(pair.bob.clone()).expect("fold");
    pair.engine
        .apply_folded(&folded.snapshot)
        .expect("restore eph recv");
}

#[test]
fn fold_restores_group_offer_photo() {
    let mut pair = established_pair();
    let photo = webp();
    let (grouped, _) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            Some(&photo),
        )
        .expect("group");
    pair.ada = grouped.state;
    let writes: Vec<_> = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let Conversation::Group(GroupQuery::GroupOffer(before)) = pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, offer.conversation_id)
        .expect("ov")
    else {
        panic!("offer");
    };
    assert!(before.photo.is_some());
    let mut fold_state = pair.bob.clone();
    fold_state.persist_log.clear();
    let folded = pair.engine.fold(fold_state).expect("fold");
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("restore");
    let Conversation::Group(GroupQuery::GroupOffer(after)) = pair
        .engine
        .get_conversation(&restored, pair.ie_uid, pair.ie_iid, offer.conversation_id)
        .expect("after")
    else {
        panic!("offer after reload");
    };
    assert!(after.photo.is_some(), "offer photo survives fold");
}

#[test]
fn fold_restores_group_offer_rejected() {
    let mut pair = established_pair();
    let (grouped, _) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let writes: Vec<_> = pair.engine.poll(&pair.ada).expect("p").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let rejected = pair
        .engine
        .reject_group(
            pair.bob,
            &pair.rng,
            crate::protocol::v1::ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("reject");
    let mut fold_state = rejected.state;
    fold_state.persist_log.clear();
    let folded = pair.engine.fold(fold_state).expect("fold");
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("restore");
    let view = pair
        .engine
        .get_conversation(&restored, pair.ie_uid, pair.ie_iid, offer.conversation_id)
        .expect("rv");
    assert!(
        matches!(
            view,
            Conversation::Group(GroupQuery::GroupFailed(GroupEnd::OfferRejected))
        ),
        "reload keeps OfferRejected, got {view:?}"
    );
}

#[test]
fn apply_folded_refuses_more_than_eight_unused_advertise_keys() {
    let pair = established_pair();
    let mut state = pair.ada.clone();
    state.persist_log.clear();
    if let Some(chains) = state.established_mut(pair.ada_ids.conversation_id) {
        for i in 0..9u8 {
            chains.ratchet.unused.push(super::super::chains::UnusedSk {
                tx_id: crate::protocol::v1::Tag::from_bytes([i; 32]),
                pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![i; 32]),
                sk: vec![i; 32],
            });
        }
    }
    let folded = pair.engine.fold(state).expect("fold");
    assert_eq!(
        pair.engine.apply_folded(&folded.snapshot).unwrap_err(),
        EngineError::MalformedPersist
    );
}

#[test]
fn deliver_live_wrong_phase_on_handshake_row() {
    let pair = established_pair();
    let (invited, cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("inv");
    let secret = invited.state.ticket(cid).expect("ticket").secret;
    let mut state = invited.state;
    assert_eq!(
        pair.engine
            .deliver_live(&mut state, &pair.rng, cid, &secret, &[])
            .unwrap_err(),
        EngineError::WrongPhase
    );
}
