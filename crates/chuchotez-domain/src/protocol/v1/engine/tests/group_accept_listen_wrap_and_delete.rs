//! Group accept, listen, wrap after kick, and delete.

use super::support::{ack_all, established_pair, group_live_pair, ingest_durable};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    ChatItem, Conversation, ConversationRef, EngineError, GroupEnd, GroupQuery, Policy, kem_ct_len,
};

#[test]
fn accept_group_without_display_name_is_wrong_phase() {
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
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
    let unnamed = pair
        .engine
        .unset_display_name(pair.bob, pair.ie_uid, pair.ie_iid)
        .expect("unset");
    let err = pair
        .engine
        .accept_group(
            unnamed.state,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        EngineError::WrongPhase,
        "accept_group requires a DisplayName"
    );
}

#[test]
fn invitee_listen_includes_the_owner_group_persist_tag_after_accept() {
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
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
    pair.bob = accepted.state;
    let writes = pair.engine.poll(&pair.bob).expect("a").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    let roster = pair.engine.poll(&pair.ada).expect("rost").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    let live = super::super::group::group_live(&pair.ada, gid).expect("owner live");
    let owner = live
        .members
        .iter()
        .find(|member| member.signing_pk == live.owner_signing_pk)
        .expect("owner member");
    let now = pair.ada.ticked.expect("tick");
    let bin = crate::protocol::v1::payload::time_bin(now);
    let owner_tag = super::super::live::bin_tag(
        pair.engine.suite.hmac(),
        owner.send_tag_key,
        b"chuchotez/1/group-persist-bin",
        bin,
    );
    let listen = pair.engine.poll(&pair.bob).expect("listen").listen_durable;
    assert!(
        listen.iter().any(|loc| loc.tag == owner_tag),
        "invitee listen_durable includes the owner group persist tag after accept"
    );
}

#[test]
fn remaining_member_opens_group_chat_after_owner_kick_rekey() {
    let (mut pair, gid) = group_live_pair();
    pair.ada = ack_all(&pair.engine, pair.ada);
    let (invited, carol_dm) = pair
        .engine
        .create_invite(
            pair.ada.clone(),
            &pair.rng,
            pair.uid,
            pair.iid,
            1_800_000_000,
            None,
        )
        .expect("carol invite");
    pair.ada = invited.state;
    let ticket = pair
        .engine
        .ticket_host_string(
            &pair.ada,
            &ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_dm,
            },
        )
        .expect("ticket");
    let notice: Vec<_> = pair.engine.poll(&pair.ada).expect("n").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    let carol_tick = pair
        .engine
        .tick(crate::protocol::v1::EngineState::new(), 1_700_000_000)
        .expect("ct");
    let (carol_user, carol_uid) = pair
        .engine
        .create_user(carol_tick.state, &pair.rng)
        .expect("cu");
    let (carol_id, carol_iid) = pair
        .engine
        .create_identity(
            carol_user.state,
            &pair.rng,
            carol_uid,
            crate::protocol::v1::Policy::Classic,
        )
        .expect("ci");
    let carol_named = pair
        .engine
        .set_display_name(carol_id.state, &pair.rng, carol_uid, carol_iid, "Carol")
        .expect("cn");
    let (received, _) = pair
        .engine
        .receive_ticket(carol_named.state, &pair.rng, carol_uid, carol_iid, &ticket)
        .expect("cr");
    let minted = pair
        .engine
        .ingest_list(
            received.state,
            &pair.rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("cm");
    let intro: Vec<_> = pair.engine.poll(&minted.state).expect("ci2").write_durable;
    let mut carol = ack_all(&pair.engine, minted.state);
    pair.ada = pair
        .engine
        .ingest_list(
            pair.ada,
            &pair.rng,
            intro[0].channel.clone(),
            intro[0].tag,
            &intro.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("ai")
        .state;
    let owner_intro: Vec<_> = pair.engine.poll(&pair.ada).expect("oi").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = pair
        .engine
        .ingest_list(
            carol,
            &pair.rng,
            owner_intro[0].channel.clone(),
            owner_intro[0].tag,
            &owner_intro
                .iter()
                .map(|w| w.body.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ci3")
        .state;
    carol = pair
        .engine
        .confirm_established(
            carol,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: carol_dm,
            },
        )
        .expect("cc")
        .state;
    pair.ada = pair
        .engine
        .confirm_established(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: carol_dm,
            },
        )
        .expect("ac")
        .state;
    let ada_conf: Vec<_> = pair.engine.poll(&pair.ada).expect("acf").write_durable;
    let carol_conf: Vec<_> = pair.engine.poll(&carol).expect("ccf").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &carol_conf);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &ada_conf);
    let carol_child = pair
        .engine
        .list_conversations(&carol, carol_uid, carol_iid)
        .expect("clist")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("carol child");
    let added = pair
        .engine
        .add_group_member(
            pair.ada.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            pair.engine
                .list_conversations(&pair.ada, pair.uid, pair.iid)
                .expect("alist")
                .into_iter()
                .find(|row| {
                    matches!(row.conversation, Conversation::DirectMessage(_))
                        && row.conversation_id != pair.ada_ids.conversation_id
                })
                .expect("ada carol dm")
                .conversation_id,
        )
        .expect("add");
    pair.ada = added.state;
    let invite = pair.engine.poll(&pair.ada).expect("ginv").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &invite);
    let offer = pair
        .engine
        .list_conversations(&carol, carol_uid, carol_iid)
        .expect("coff")
        .into_iter()
        .find(|row| {
            matches!(
                row.conversation,
                Conversation::Group(GroupQuery::GroupOffer(_))
            )
        })
        .expect("carol offer");
    let accepted = pair
        .engine
        .accept_group(
            carol,
            &pair.rng,
            ConversationRef {
                user_id: carol_uid,
                identity_id: carol_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("cacc");
    carol = accepted.state;
    let acc_writes = pair.engine.poll(&carol).expect("caw").write_durable;
    carol = ack_all(&pair.engine, carol);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &acc_writes);
    let roster = pair.engine.poll(&pair.ada).expect("rost").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &roster);
    carol = ingest_durable(&mut pair.engine, &pair.rng, carol, &roster);
    let carol_pk = match pair
        .engine
        .get_conversation(&carol, carol_uid, carol_iid, offer.conversation_id)
        .expect("carol group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view
            .members
            .iter()
            .find(|m| m.name.as_str() == "Carol")
            .map(|m| m.signing_pk.clone())
            .unwrap_or_else(|| view.members.last().expect("member").signing_pk.clone()),
        other => panic!("carol live group, got {other:?}"),
    };
    let kicked = pair
        .engine
        .kick_group_member(
            pair.ada.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            carol_pk.as_bytes(),
        )
        .expect("kick");
    pair.ada = kicked.state;
    let kick_writes = pair.engine.poll(&pair.ada).expect("kw").write_durable;
    pair.ada = ack_all(&pair.engine, pair.ada);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &kick_writes);
    let sent = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "after-kick",
            None,
        )
        .expect("send");
    pair.ada = sent.state;
    let chat = pair.engine.poll(&pair.ada).expect("chat").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &kick_writes);
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &chat);
    let messages = match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("bob group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view.messages,
        other => panic!("bob remains in the group, got {other:?}"),
    };
    assert!(
        messages.iter().any(|item| matches!(
            &item.item,
            ChatItem::Text(text) if text.body == "after-kick"
        )),
        "a remaining member opens group chat sealed under the rekeyed secret"
    );
    let _ = carol_child;
}

#[test]
fn group_query_member_names_are_the_member_display_names() {
    let (pair, gid) = group_live_pair();
    let names: Vec<_> = match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("group")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => view
            .members
            .iter()
            .map(|member| member.name.as_str().to_owned())
            .collect(),
        other => panic!("live group, got {other:?}"),
    };
    assert!(
        names.iter().any(|name| name == "Ada") && names.iter().any(|name| name == "Bob"),
        "GroupMemberQuery.name is that member's display name, got {names:?}"
    );
}

#[test]
fn delete_identity_posts_group_leave_packets() {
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
    pair.ada = ack_all(&pair.engine, pair.ada);
    let deleted = pair
        .engine
        .delete_identity(pair.ada, &pair.rng, pair.uid, pair.iid)
        .expect("delete");
    let writes = pair
        .engine
        .poll(&deleted.state)
        .expect("after")
        .write_durable;
    assert!(
        !writes.is_empty()
            && deleted.state.bodies().iter().any(|tx| {
                matches!(tx.payload, TxPayload::GroupLeave) && tx.conversation_id == gid
            }),
        "delete_identity posts TxGroupLeave packets on every group that identity is in"
    );
}

#[test]
fn delete_conversation_on_group_offer_rejects_offer() {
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
    let invite_writes = pair.engine.poll(&pair.ada).expect("i").write_durable;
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
    let deleted = pair
        .engine
        .delete_conversation(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
        )
        .expect("deleteConversation on GroupOffer is rejectGroup");
    assert!(
        matches!(
            pair.engine
                .get_conversation(
                    &deleted.state,
                    pair.ie_uid,
                    pair.ie_iid,
                    offer.conversation_id
                )
                .expect("offer after delete"),
            Conversation::Group(GroupQuery::GroupFailed(GroupEnd::OfferRejected))
        ),
        "deleteConversation on GroupOffer stores OfferRejected"
    );
}

#[test]
fn group_wrap_kem_ct_is_a_kem_ciphertext() {
    let (pair, gid) = group_live_pair();
    let wrap = pair
        .ada
        .bodies()
        .into_iter()
        .find_map(|tx| match tx.payload {
            TxPayload::GroupWrap(wrap) if tx.conversation_id == gid => Some(wrap),
            _ => None,
        })
        .expect("TxGroupWrap");
    assert_eq!(
        wrap.kem_ct.len(),
        kem_ct_len(Policy::Classic),
        "TxGroupWrap.kem_ct is a KemCiphertext opened with the advertise unused sk"
    );
}

#[test]
fn poll_list_includes_group_catch_up_tags() {
    let (mut pair, gid) = group_live_pair();
    pair.ada = ack_all(&pair.engine, pair.ada);
    let sent = pair
        .engine
        .send_text(
            pair.ada.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "hi",
            None,
        )
        .expect("send");
    pair.ada = sent.state;
    let writes = pair.engine.poll(&pair.ada).expect("p").write_durable;
    let list = pair.engine.poll(&pair.bob).expect("poll").list;
    assert!(
        !writes.is_empty()
            && writes.iter().any(|write| {
                list.iter()
                    .any(|loc| loc.tag == write.tag && loc.channel == write.channel)
            }),
        "poll.list catch-up includes live group persist tags"
    );
}

#[test]
fn dm_ingest_still_opens_after_group_accept_before_roster() {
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
    pair.bob = pair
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
        .expect("acc")
        .state;
    let sent = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "dm-after-accept", None)
        .expect("dm");
    let writes = pair.engine.poll(&sent.state).expect("p").write_durable;
    pair.bob = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
    let saw = match pair
        .engine
        .get_conversation(
            &pair.bob,
            pair.ie_uid,
            pair.ie_iid,
            pair.bob_ids.conversation_id,
        )
        .expect("dm")
    {
        Conversation::DirectMessage(dm) => dm.messages.iter().any(
            |item| matches!(&item.item, ChatItem::Text(text) if text.body == "dm-after-accept"),
        ),
        other => panic!("direct message, got {other:?}"),
    };
    assert!(
        saw,
        "a DM packet still opens after acceptGroup and before the roster arrives"
    );
}

#[test]
fn delete_conversation_on_established_group_posts_leave_packets() {
    let (pair, gid) = group_live_pair();
    let ada = ack_all(&pair.engine, pair.ada.clone());
    let deleted = pair
        .engine
        .delete_conversation(
            ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
        )
        .expect("del");
    let writes = pair.engine.poll(&deleted.state).expect("p").write_durable;
    assert!(
        !writes.is_empty() && !deleted.persist().is_empty(),
        "deleteConversation on Group Established posts TxGroupLeave packets"
    );
    assert!(matches!(
        pair.engine
            .get_conversation(&deleted.state, pair.uid, pair.iid, gid)
            .expect("left"),
        Conversation::Group(GroupQuery::GroupFailed(GroupEnd::Left))
    ));
}
