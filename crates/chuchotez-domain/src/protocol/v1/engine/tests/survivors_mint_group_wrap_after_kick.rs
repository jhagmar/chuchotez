//! A surviving non-owner mints TxGroupWrap after kick.

use super::support::{ack_all, established_pair, ingest_durable, signing_secret};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    Conversation, ConversationRef, EngineState, GroupQuery, Policy, SigningPublicKey,
};

#[test]
fn survivors_mint_group_wrap_after_kick() {
    let mut pair = established_pair();
    let (invited, carol_cid) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("carol-inv");
    pair.ada = invited.state;
    let carol_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: carol_cid,
    };
    let ticket = pair
        .engine
        .ticket_host_string(&pair.ada, &carol_ids)
        .expect("ticket");
    let notice = pair.engine.poll(&pair.ada).expect("n").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);

    let carol_tick = pair
        .engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("carol-tick");
    let (carol_user, carol_uid) = pair
        .engine
        .create_user(carol_tick.state, &pair.rng)
        .expect("carol-user");
    let (carol_id, carol_iid) = pair
        .engine
        .create_identity(carol_user.state, &pair.rng, carol_uid, Policy::Classic)
        .expect("carol-id");
    let carol_named = pair
        .engine
        .set_display_name(carol_id.state, &pair.rng, carol_uid, carol_iid, "Carol")
        .expect("carol-name");
    let (received, _) = pair
        .engine
        .receive_ticket(carol_named.state, &pair.rng, carol_uid, carol_iid, &ticket)
        .expect("recv");
    let mut carol = pair
        .engine
        .ingest_list(
            received.state,
            &pair.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice")
        .state;
    let intro = pair.engine.poll(&carol).expect("i").write_durable;
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &intro);
    let inv_intro = pair.engine.poll(&pair.ada).expect("ii").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &inv_intro);
    let carol_hs = ConversationRef {
        user_id: carol_uid,
        identity_id: carol_iid,
        conversation_id: carol_cid,
    };
    carol = pair
        .engine
        .confirm_established(carol, &pair.rng, carol_hs)
        .expect("carol-c")
        .state;
    pair.ada = pair
        .engine
        .confirm_established(pair.ada, &pair.rng, carol_ids)
        .expect("ada-c")
        .state;
    let ada_conf = pair.engine.poll(&pair.ada).expect("ac").write_durable;
    let carol_conf = pair.engine.poll(&carol).expect("cc").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ack_all(&pair.engine, carol);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_conf);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_conf);

    let ada_carol = pair
        .engine
        .list_conversations(&pair.ada, pair.uid, pair.iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(row.conversation, Conversation::DirectMessage(_))
                && row.conversation_id != pair.ada_ids.conversation_id
        })
        .expect("dm")
        .conversation_id;
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id, ada_carol],
            "Team",
            None,
        )
        .expect("group");
    pair.ada = grouped.state;
    let invites = pair.engine.poll(&pair.ada).expect("gi").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invites);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &invites);

    let bob_offer = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("bo")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("bob-offer");
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: bob_offer.conversation_id,
            },
        )
        .expect("bob-acc")
        .state;
    let carol_offer = pair
        .engine
        .list_conversations(&carol, carol_uid, carol_iid)
        .expect("co")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("carol-offer");
    carol = pair
        .engine
        .accept_group(
            carol,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: carol_offer.conversation_id,
            },
        )
        .expect("carol-acc")
        .state;
    let bob_accepts = pair.engine.poll(&pair.bob).expect("baw").write_durable;
    let carol_accepts = pair.engine.poll(&carol).expect("caw").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_accepts);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_accepts);
    let roster = pair.engine.poll(&pair.ada).expect("rw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &roster);
    for _ in 0..4 {
        let ada_writes = pair.engine.poll(&pair.ada).expect("ap").write_durable;
        let bob_writes = pair.engine.poll(&pair.bob).expect("bp").write_durable;
        let carol_writes = pair.engine.poll(&carol).expect("cp").write_durable;
        pair.ada = ack_all(&pair.engine, pair.ada);
        pair.bob = ack_all(&pair.engine, pair.bob);
        carol = ack_all(&pair.engine, carol);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &bob_writes);
        pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_writes);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &ada_writes);
        pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &carol_writes);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_writes);
        carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &bob_writes);
    }

    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let (_, carol_pk, _) = signing_secret(&carol, carol_uid, carol_iid);
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, group_ids, &bob_pk)
        .expect("kick")
        .state;
    let kick_writes = pair.engine.poll(&pair.ada).expect("kw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &kick_writes);
    let carol_from = SigningPublicKey::from_bytes(carol_pk);
    let minted = carol.bodies().into_iter().any(|body| {
        matches!(
            body.payload,
            TxPayload::GroupWrap(wrap) if wrap.from == carol_from
        )
    });
    assert!(minted, "a surviving non-owner mints TxGroupWrap after kick");
}
