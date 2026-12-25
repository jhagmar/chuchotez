use super::support::{ack_all, established_pair, ingest_durable, signing_secret};
use crate::protocol::Rng;
use crate::protocol::v1::payload::{TxGroupRoster, TxPayload};
use crate::protocol::v1::{Conversation, ConversationRef, EngineState, GroupQuery, Policy};

fn invitee_offer(
    engine: &super::super::Engine,
    state: &EngineState,
    uid: crate::protocol::v1::UserId,
    iid: crate::protocol::v1::IdentityId,
) -> ConversationRef {
    let row = engine
        .list_conversations(state, uid, iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: row.conversation_id,
    }
}

#[test]
fn group_accept_promotes_the_sender_who_accepted() {
    let mut owner = established_pair();
    let bob_pk = match owner
        .engine
        .get_conversation(
            &owner.ada,
            owner.uid,
            owner.iid,
            owner.ada_ids.conversation_id,
        )
        .expect("bob dm")
    {
        Conversation::DirectMessage(dm) => dm.signing_pk,
        other => panic!("{other:?}"),
    };

    let (invited, cid) = owner
        .engine
        .create_invite(
            owner.ada.clone(),
            &owner.rng,
            owner.uid,
            owner.iid,
            1_800_000_000,
            None,
        )
        .expect("carol invite");
    let carol_ids = ConversationRef {
        user_id: owner.uid,
        identity_id: owner.iid,
        conversation_id: cid,
    };
    let ticket = owner
        .engine
        .ticket_host_string(&invited.state, &carol_ids)
        .expect("ticket");
    let notice: Vec<_> = owner.engine.poll(&invited.state).expect("np").write_durable;
    owner.ada = ack_all(&owner.engine, invited.state);

    let carol_tick = owner
        .engine
        .tick(EngineState::new(), 1_700_000_000)
        .expect("ct");
    let (carol_user, carol_uid) = owner
        .engine
        .create_user(carol_tick.state, &owner.rng)
        .expect("cu");
    let (carol_id, carol_iid) = owner
        .engine
        .create_identity(carol_user.state, &owner.rng, carol_uid, Policy::Classic)
        .expect("ci");
    let carol_named = owner
        .engine
        .set_display_name(carol_id.state, &owner.rng, carol_uid, carol_iid, "Cyd")
        .expect("cn");
    let (received, _carol_local) = owner
        .engine
        .receive_ticket(carol_named.state, &owner.rng, carol_uid, carol_iid, &ticket)
        .expect("recv");
    let notice_bodies: Vec<Vec<u8>> = notice.iter().map(|w| w.body.clone()).collect();
    let mut carol = owner
        .engine
        .ingest_list(
            received.state,
            &owner.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice_bodies,
        )
        .expect("carol notice")
        .state;
    let intro: Vec<_> = owner.engine.poll(&carol).expect("ip").write_durable;
    carol = ack_all(&owner.engine, carol);
    let intro_bodies: Vec<Vec<u8>> = intro.iter().map(|w| w.body.clone()).collect();
    owner.ada = owner
        .engine
        .ingest_list(
            owner.ada,
            &owner.rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro_bodies,
        )
        .expect("owner intro")
        .state;
    let owner_intro: Vec<_> = owner.engine.poll(&owner.ada).expect("oip").write_durable;
    owner.ada = ack_all(&owner.engine, owner.ada);
    let owner_intro_bodies: Vec<Vec<u8>> = owner_intro.iter().map(|w| w.body.clone()).collect();
    carol = owner
        .engine
        .ingest_list(
            carol,
            &owner.rng,
            owner_intro[0].channel.clone(),
            owner_intro[0].tag,
            &owner_intro_bodies,
        )
        .expect("carol intro")
        .state;
    let carol_hs = ConversationRef {
        user_id: carol_uid,
        identity_id: carol_iid,
        conversation_id: cid,
    };
    carol = owner
        .engine
        .confirm_established(carol, &owner.rng, carol_hs)
        .expect("cc")
        .state;
    owner.ada = owner
        .engine
        .confirm_established(owner.ada, &owner.rng, carol_ids)
        .expect("oc")
        .state;
    let carol_child = owner
        .engine
        .list_conversations(&owner.ada, owner.uid, owner.iid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(dm) if dm.signing_pk.as_bytes() != bob_pk.as_bytes() => {
                Some((row.conversation_id, dm.signing_pk))
            }
            _ => None,
        })
        .expect("carol child");

    let (grouped, gid) = owner
        .engine
        .create_group(
            owner.ada.clone(),
            &owner.rng,
            owner.uid,
            owner.iid,
            &[owner.ada_ids.conversation_id, carol_child.0],
            "Team",
            None,
        )
        .expect("group");
    owner.ada = grouped.state;
    let live = super::super::group::group_live(&owner.ada, gid).expect("live");
    assert_eq!(live.pending.len(), 2);
    assert_eq!(
        live.pending[0].signing_pk.as_bytes(),
        bob_pk.as_bytes(),
        "fixture keeps Bob as pending[0]"
    );
    let invites: Vec<_> = owner.engine.poll(&owner.ada).expect("gp").write_durable;
    owner.ada = ack_all(&owner.engine, owner.ada);
    owner.bob = ingest_durable(&mut owner.engine, &owner.rng, owner.bob, &invites);
    carol = ingest_durable(&mut owner.engine, &owner.rng, carol, &invites);

    let carol_offer = invitee_offer(&owner.engine, &carol, carol_uid, carol_iid);
    carol = owner
        .engine
        .accept_group(carol, &owner.rng, carol_offer)
        .expect("carol accept")
        .state;
    let accept_writes: Vec<_> = owner.engine.poll(&carol).expect("ap").write_durable;
    owner.ada = ingest_durable(&mut owner.engine, &owner.rng, owner.ada, &accept_writes);

    let view = owner
        .engine
        .get_conversation(&owner.ada, owner.uid, owner.iid, gid)
        .expect("gv");
    let Conversation::Group(GroupQuery::GroupEstablished(g)) = view else {
        panic!("live");
    };
    assert!(
        g.members
            .iter()
            .any(|m| m.signing_pk.as_bytes() == carol_child.1.as_bytes()),
        "the accepting sender joins"
    );
    assert!(
        g.members
            .iter()
            .all(|m| m.signing_pk.as_bytes() != bob_pk.as_bytes()),
        "a pending invitee who did not accept stays pending"
    );
}

#[test]
fn roster_with_an_older_epoch_is_ignored() {
    let mut pair = established_pair();
    let (grouped, gid) = pair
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
    let mut owner_state = grouped.state;
    let writes: Vec<_> = pair.engine.poll(&owner_state).expect("gw").write_durable;
    owner_state = ack_all(&pair.engine, owner_state);
    let mut bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let offer = pair
        .engine
        .list_conversations(&bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                crate::protocol::v1::Conversation::Group(
                    crate::protocol::v1::GroupQuery::GroupOffer(_)
                )
            )
        })
        .expect("offer");
    bob = pair
        .engine
        .accept_group(
            bob,
            &pair.rng,
            crate::protocol::v1::ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("accept")
        .state;
    let accept_writes: Vec<_> = pair.engine.poll(&bob).expect("aw").write_durable;
    owner_state = ingest_durable(&mut pair.engine, &pair.rng, owner_state, &accept_writes);
    let live = super::super::group::group_live(&owner_state, gid).expect("live");
    let epoch = live.epoch;
    assert!(epoch > 0, "accept advances the roster epoch");
    let chains_len = live.chains.send.len();
    let persistents = live.persistents.clone();
    let members = live.members.clone();
    let mut state = owner_state;
    let (policy, _, sign_sk) = signing_secret(&state, pair.uid, pair.iid);
    let mut roster = TxGroupRoster {
        epoch: epoch.saturating_sub(1),
        members,
        sig: vec![0; crate::protocol::v1::sign::sign_sig_len(policy)],
    };
    let json = crate::protocol::v1::codec::payload_to_json(
        pair.engine.suite.b64u(),
        &TxPayload::GroupRoster(roster.clone()),
    );
    let bytes = pair.engine.suite.canonical_json().encode(&json);
    roster.sig = pair
        .engine
        .suite
        .sign()
        .sign(policy, &sign_sk, &bytes, &pair.rng.random32())
        .expect("sig");
    pair.engine
        .on_group_payload(
            &mut state,
            &pair.rng,
            gid,
            &TxPayload::GroupRoster(roster),
            None,
        )
        .expect("roster");
    let live = super::super::group::group_live(&state, gid).expect("still");
    assert_eq!(live.epoch, epoch);
    assert_eq!(live.chains.send.len(), chains_len);
    assert_eq!(live.persistents, persistents);
}
