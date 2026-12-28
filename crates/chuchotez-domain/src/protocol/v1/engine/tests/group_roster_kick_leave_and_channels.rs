//! group roster kick leave and channels.

use super::support::{
    ack_all, established_pair, established_pair_with_ephemeral, group_live_pair, ingest_durable,
    signing_secret,
};
use crate::protocol::Rng;
use crate::protocol::v1::fixtures::{CounterRng, sample_durable, test_engine};
use crate::protocol::v1::payload::{TxGroupRoster, TxPayload};
use crate::protocol::v1::{
    Address, Conversation, ConversationRef, Defaults, Engine, EngineState, GroupQuery, Kind,
    NotificationPrivacy, Policy, UnlockSecret,
};

#[test]
fn group_typing_posts_an_ephemeral_write() {
    let mut pair = established_pair_with_ephemeral();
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
    pair.ada = grouped.state;
    let before = pair.ada.eph_writes.len();
    let typed = pair
        .engine
        .send_typing(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            true,
        )
        .expect("typing");
    assert!(
        typed.state.eph_writes.len() > before,
        "send_typing on GroupEstablished posts PacketTyping on the group ephemerals"
    );
}

#[test]
fn group_ephemeral_typing_ingest_opens_on_the_peer() {
    let mut pair = established_pair_with_ephemeral();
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
    pair.ada = pair
        .engine
        .tick(grouped.state, 1_700_000_003)
        .expect("flush-invite")
        .state;
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_000_003)
        .expect("bob-tick")
        .state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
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
    let accepted = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("acc");
    pair.bob = pair
        .engine
        .tick(accepted.state, 1_700_000_006)
        .expect("flush-acc")
        .state;
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_006)
        .expect("ada-tick")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    pair.ada = pair
        .engine
        .tick(pair.ada, 1_700_000_009)
        .expect("flush-rost")
        .state;
    let roster = pair.engine.poll(&pair.ada).expect("rost").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    pair.bob = pair
        .engine
        .tick(pair.bob, 1_700_000_009)
        .expect("bob-tick-typed")
        .state;
    let typed = pair
        .engine
        .send_typing(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            true,
        )
        .expect("typing");
    let eph = typed
        .state
        .eph_writes
        .last()
        .cloned()
        .expect("group typing write");
    pair.engine
        .ingest_ephemeral_packet(pair.bob, &pair.rng, eph.channel, eph.tag, &eph.body)
        .expect("group ephemeral typing ingest matches the live group");
}

#[test]
fn group_query_member_typing_is_set_after_a_typing_note() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.ada.ticked.expect("tick");
    let (actor, _) =
        super::super::live::local_material(&pair.engine, &pair.ada, gid).expect("actor");
    pair.engine
        .note_typing(&mut pair.ada, gid, actor, true, now);
    let view = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view,
        other => panic!("live group, got {other:?}"),
    };
    assert!(
        view.members.iter().any(|member| member.typing.is_some()),
        "GroupMemberQuery.typing is set from the conversation typing note"
    );
}

#[test]
fn group_query_member_presence_is_set_after_a_presence_note() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.ada.ticked.expect("tick");
    pair.engine.note_presence(&mut pair.ada, gid, now);
    let view = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view,
        other => panic!("live group, got {other:?}"),
    };
    assert!(
        view.members.iter().any(|member| member.presence.is_some()),
        "GroupMemberQuery.presence is set from the conversation presence note"
    );
}

#[test]
fn invitee_ingests_the_owner_roster_after_accept() {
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
    pair.ada = grouped.state;
    let invite_writes = pair.engine.poll(&pair.ada).expect("inv").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob =
        super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite_writes);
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
    let accepted = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("accept");
    pair.bob = accepted.state;
    let accept_writes = pair.engine.poll(&pair.bob).expect("acc").write_durable;
    pair.bob = super::support::ack_all(&pair.engine, pair.bob);
    pair.ada =
        super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &accept_writes);
    let roster_writes = pair.engine.poll(&pair.ada).expect("roster").write_durable;
    for write in &roster_writes {
        if let Ok(ok) = pair.engine.ingest_packet(
            pair.bob.clone(),
            &pair.rng,
            write.channel.clone(),
            write.tag,
            &write.body,
        ) {
            pair.bob = ok.state;
        }
    }
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.members.len() >= 2,
                "after accept the invitee applies the owner roster from poll writes"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn accept_group_keeps_invite_channels() {
    let owner_ch = sample_durable();
    let invitee_ch = crate::protocol::v1::DurableChannel::new(
        Kind::try_from("nostr").expect("k"),
        Address::try_from("wss://other.example").expect("a"),
    );
    let owner_defaults = Defaults::try_new(
        vec![owner_ch.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("od");
    let invitee_defaults = Defaults::try_new(
        vec![invitee_ch.clone()],
        Vec::new(),
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("id");
    let suite = test_engine().suite.clone();
    let mut owner_engine = Engine::new(suite.clone(), owner_defaults);
    let mut invitee_engine = Engine::new(suite, invitee_defaults);
    let rng = CounterRng::new();
    let owner_wrap = owner_engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("ow");
    let invitee_wrap = invitee_engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("iw");
    let now = 1_700_000_000;
    let mut ada = owner_engine.tick(owner_wrap.state, now).expect("ot").state;
    let mut bob = invitee_engine
        .tick(invitee_wrap.state, now)
        .expect("it")
        .state;
    let (created, uid) = owner_engine.create_user(ada, &rng).expect("user");
    let (created, iid) = owner_engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    ada = owner_engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name")
        .state;
    let (invited, cid) = owner_engine
        .create_invite(ada, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = owner_engine
        .ticket_host_string(&invited.state, &ids)
        .expect("t");
    let notice: Vec<_> = owner_engine.poll(&invited.state).expect("p").write_durable;
    ada = ack_all(&owner_engine, invited.state);
    let (ie_user, ie_uid) = invitee_engine.create_user(bob, &rng).expect("iu");
    let (ie_id, ie_iid) = invitee_engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    bob = invitee_engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in")
        .state;
    let (received, _) = invitee_engine
        .receive_ticket(bob, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let notice_bodies: Vec<Vec<u8>> = notice.iter().map(|w| w.body.clone()).collect();
    bob = invitee_engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice_bodies,
        )
        .expect("ing")
        .state;
    let intro: Vec<_> = invitee_engine.poll(&bob).expect("ip").write_durable;
    bob = ack_all(&invitee_engine, bob);
    let intro_bodies: Vec<Vec<u8>> = intro.iter().map(|w| w.body.clone()).collect();
    ada = owner_engine
        .ingest_list(
            ada,
            &rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro_bodies,
        )
        .expect("iing")
        .state;
    let owner_intro: Vec<_> = owner_engine.poll(&ada).expect("oip").write_durable;
    ada = ack_all(&owner_engine, ada);
    let owner_intro_bodies: Vec<Vec<u8>> = owner_intro.iter().map(|w| w.body.clone()).collect();
    bob = invitee_engine
        .ingest_list(
            bob,
            &rng,
            owner_intro[0].channel.clone(),
            owner_intro[0].tag,
            &owner_intro_bodies,
        )
        .expect("ieing")
        .state;
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    bob = invitee_engine
        .confirm_established(bob, &rng, ie_ids)
        .expect("ieconf")
        .state;
    ada = owner_engine
        .confirm_established(ada, &rng, ids)
        .expect("conf")
        .state;
    let (ada_ex, bob_ex) = super::support::exchange_confirm(&mut owner_engine, &rng, ada, bob);
    ada = ada_ex;
    bob = bob_ex;
    let child = owner_engine
        .list_conversations(&ada, uid, iid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("child");
    let (grouped, gid) = owner_engine
        .create_group(ada, &rng, uid, iid, &[child], "Team", None)
        .expect("group");
    ada = grouped.state;
    let invite_writes = owner_engine.poll(&ada).expect("gw").write_durable;
    bob = ingest_durable(&mut invitee_engine, &rng, bob, &invite_writes);
    let offer = invitee_engine
        .list_conversations(&bob, ie_uid, ie_iid)
        .expect("olist")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("offer");
    let accepted = invitee_engine
        .accept_group(
            bob,
            &rng,
            ConversationRef {
                user_id: ie_uid,
                identity_id: ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("acc");
    match invitee_engine
        .get_conversation(&accepted.state, ie_uid, ie_iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert_eq!(view.persistents, vec![owner_ch]);
            assert_ne!(view.persistents, vec![invitee_ch]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_wrap_advertise_tx_names_a_tx_advertise() {
    let (pair, gid) = group_live_pair();
    let wraps: Vec<_> = pair
        .ada
        .bodies()
        .into_iter()
        .filter_map(|tx| match tx.payload {
            TxPayload::GroupWrap(wrap) if tx.conversation_id == gid => Some(wrap),
            _ => None,
        })
        .collect();
    assert!(!wraps.is_empty());
    for wrap in wraps {
        assert!(
            pair.ada.bodies().iter().any(|tx| {
                matches!(tx.payload, TxPayload::Advertise { .. })
                    && pair
                        .engine
                        .tx_id(&pair.ada.established_secret(gid).expect("sec"), &tx.payload)
                        == wrap.advertise_tx
            }),
            "TxGroupWrap.advertise_tx is the tx_id of a TxAdvertise"
        );
    }
}

#[test]
fn kick_mints_new_group_sending_chains() {
    let (mut pair, gid) = group_live_pair();
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    pair.ada = pair
        .engine
        .send_text(pair.ada, &pair.rng, ids, "before", None)
        .expect("text")
        .state;
    let (_, signing, _) = super::support::signing_secret(&pair.ada, pair.uid, pair.iid);
    let actor = crate::protocol::v1::Actor::signing(signing.clone());
    let before = pair
        .ada
        .chains(gid)
        .and_then(|c| c.send.get(&actor).cloned())
        .expect("chain");
    let bob_pk = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => dm.signing_pk,
        other => panic!("{other:?}"),
    };
    pair.ada = pair
        .engine
        .kick_group_member(pair.ada, &pair.rng, ids, bob_pk.as_bytes())
        .expect("kick")
        .state;
    let after = pair
        .ada
        .chains(gid)
        .and_then(|c| c.send.get(&actor).cloned())
        .expect("chain after");
    assert_ne!(
        before.root, after.root,
        "kick mints new group sending chains"
    );
}

#[test]
fn leave_ingest_drops_the_leaver_from_peer_membership() {
    let (mut pair, gid) = group_live_pair();
    let bob_ids = pair
        .engine
        .list_conversations(&pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("list")
        .into_iter()
        .find(|row| row.conversation_id == gid)
        .map(|row| ConversationRef {
            user_id: pair.ie_uid,
            identity_id: pair.ie_iid,
            conversation_id: row.conversation_id,
        })
        .expect("bob group");
    let left = pair
        .engine
        .leave_group(pair.bob, &pair.rng, bob_ids)
        .expect("leave");
    let writes = pair.engine.poll(&left.state).expect("lw").write_durable;
    assert!(!writes.is_empty(), "leave posts TxGroupLeave packets");
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    assert!(
        pair.ada
            .bodies()
            .iter()
            .any(|tx| matches!(tx.payload, TxPayload::GroupLeave) && tx.conversation_id == gid),
        "owner ingest stores TxGroupLeave"
    );
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("g")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let bob_pk = match pair
                .engine
                .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
                .expect("dm")
            {
                Conversation::DirectMessage(dm) => dm.signing_pk,
                other => panic!("{other:?}"),
            };
            assert!(
                view.members
                    .iter()
                    .all(|m| m.signing_pk.as_bytes() != bob_pk.as_bytes()),
                "TxGroupLeave ingest drops the leaver from membership"
            );
        }
        other => panic!("{other:?}"),
    }
}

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
        group_id: gid,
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

#[test]
fn kick_ingest_stores_kicked_on_the_removed_member() {
    let (mut pair, gid) = group_live_pair();
    let bob_pk = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid).1;
    let ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let kicked = pair
        .engine
        .kick_group_member(pair.ada.clone(), &pair.rng, ids, bob_pk.as_slice())
        .expect("kick");
    pair.ada = kicked.state;
    let writes = pair.engine.poll(&pair.ada).expect("kw").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("bob")
    {
        Conversation::Group(GroupQuery::GroupFailed(crate::protocol::v1::GroupEnd::Kicked)) => {}
        other => panic!("kick ingest stores Kicked, got {other:?}"),
    }
}

#[test]
fn reject_ingest_drops_the_pending_invitee() {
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
    pair.ada = grouped.state;
    let invite = pair.engine.poll(&pair.ada).expect("i").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &invite);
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
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("reject");
    let writes = pair.engine.poll(&rejected.state).expect("rw").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let pending = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("owner")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view.pending.len(),
        other => panic!("owner stays live, got {other:?}"),
    };
    assert_eq!(pending, 0, "reject ingest drops the pending invitee");
}
