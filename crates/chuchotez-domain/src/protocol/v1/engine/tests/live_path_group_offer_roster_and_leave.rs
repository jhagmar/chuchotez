use super::support::established_pair_with_ephemeral;
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{
    Address, Conversation, ConversationRef, EngineError, GroupQuery, Kind, Tag,
};

#[test]
fn live_path_group_offer_roster_and_leave() {
    let mut pair = established_pair_with_ephemeral();
    let eph_mark = pair.ada.eph_writes.len();
    let (grouped, gid) = pair
        .engine
        .create_group(
            pair.ada,
            &pair.rng,
            pair.uid,
            pair.iid,
            &[pair.ada_ids.conversation_id],
            "Team",
            None,
        )
        .expect("group");
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let mut webp = vec![0u8; 12];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let pictured = pair
        .engine
        .set_group_photo(grouped.state.clone(), &pair.rng, group_ids, Some(&webp))
        .expect("gpic");
    let before_group = pair
        .engine
        .get_conversation(&pictured.state, pair.uid, pair.iid, gid)
        .expect("before-g");
    let mut snap_state = pictured.state;
    snap_state.persist_log.clear();
    let folded = pair.engine.fold(snap_state).expect("fold-g");
    let restored = pair.engine.apply_folded(&folded.snapshot).expect("apply-g");
    assert_eq!(
        pair.engine
            .get_conversation(&restored, pair.uid, pair.iid, gid)
            .expect("after-g"),
        before_group
    );
    pair.engine
        .send_text(restored, &pair.rng, group_ids, "after-fold", None)
        .expect("keep");
    assert!(matches!(
        pair.engine
            .get_conversation(&grouped.state, pair.uid, pair.iid, gid)
            .expect("gq"),
        Conversation::Group(GroupQuery::GroupEstablished(_))
    ));
    assert_eq!(
        pair.engine
            .add_group_member(
                grouped.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.uid,
                    identity_id: pair.iid,
                    conversation_id: gid,
                },
                pair.ada_ids.conversation_id
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let pending_pk = super::super::group::live_mut(&mut grouped.state.clone(), gid)
        .expect("live")
        .pending[0]
        .signing_pk
        .clone();
    assert_eq!(
        pair.engine
            .kick_group_member(
                grouped.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.uid,
                    identity_id: pair.iid,
                    conversation_id: gid,
                },
                &pending_pk,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut again = grouped.state.clone();
    again.ensure_identity(
        pair.uid,
        crate::protocol::v1::IdentityId::from_bytes([7; 32]),
    );
    for user in again.users.values_mut() {
        for ident in user.identities.values_mut() {
            if let Some(node) = ident.conversations.get_mut(&gid)
                && let super::super::party::IdentityConversation::Group(
                    super::super::party::GroupPhase::Live(live),
                ) = &mut node.kind
            {
                live.pending.clear();
            }
        }
    }
    pair.engine
        .add_group_member(
            again,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            pair.ada_ids.conversation_id,
        )
        .expect("add-member");
    let mut bob = pair.bob;
    for write in grouped.state.eph_writes[eph_mark..].iter().cloned() {
        bob = pair
            .engine
            .ingest_ephemeral_packet(bob, &pair.rng, write.channel, write.tag, &write.body)
            .expect("invite-eph")
            .state;
    }
    assert!(matches!(
        pair.engine
            .get_conversation(&bob, pair.ie_uid, pair.ie_iid, gid)
            .expect("offer"),
        Conversation::Group(GroupQuery::GroupOffer(_))
    ));
    let offer_state = bob.clone();
    let _dropped = pair
        .engine
        .kick_group_member(
            bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
            &[1],
        )
        .expect("drop-offer");
    let rejected = pair
        .engine
        .reject_group(
            bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("rej");
    assert!(matches!(
        pair.engine
            .get_conversation(&rejected.state, pair.ie_uid, pair.ie_iid, gid)
            .expect("rej-q"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    let eph_before_accept = bob.eph_writes.len();
    let accepted = pair
        .engine
        .accept_group(
            bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("acc");
    let mut owner = grouped.state.clone();
    for write in accepted.state.eph_writes[eph_before_accept..]
        .iter()
        .cloned()
    {
        owner = pair
            .engine
            .ingest_ephemeral_packet(owner, &pair.rng, write.channel, write.tag, &write.body)
            .expect("acc-eph")
            .state;
    }
    assert!(
        owner
            .bodies()
            .iter()
            .any(|tx| matches!(tx.payload, TxPayload::GroupRoster(_))),
        "roster posted"
    );
    assert_eq!(
        pair.engine
            .add_group_member(
                owner.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.uid,
                    identity_id: pair.iid,
                    conversation_id: gid,
                },
                pair.ada_ids.conversation_id,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        pair.engine
            .add_group_member(
                accepted.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.ie_uid,
                    identity_id: pair.ie_iid,
                    conversation_id: gid,
                },
                pair.ada_ids.conversation_id,
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    let mut owner_live = owner.clone();
    let owner_pk = super::super::group::live_mut(&mut owner_live, gid)
        .expect("live")
        .owner_signing_pk
        .clone();
    let peer_pk = super::super::group::live_mut(&mut owner_live, gid)
        .expect("live")
        .members
        .iter()
        .find(|member| member.signing_pk != owner_pk)
        .map(|member| member.signing_pk.clone())
        .expect("peer");
    let kicked_owner = pair
        .engine
        .kick_group_member(
            owner.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            &peer_pk,
        )
        .expect("kick-member");
    let rosters: Vec<_> = kicked_owner
        .state
        .bodies()
        .iter()
        .filter_map(|tx| match &tx.payload {
            TxPayload::GroupRoster(body) => Some(body.clone()),
            _ => None,
        })
        .collect();
    let full = rosters
        .iter()
        .find(|body| {
            body.members
                .iter()
                .any(|member| member.signing_pk == peer_pk)
        })
        .cloned()
        .expect("full-roster");
    let roster = TxPayload::GroupRoster(full.clone());
    let without_peer = rosters
        .iter()
        .find(|body| {
            !body
                .members
                .iter()
                .any(|member| member.signing_pk == peer_pk)
        })
        .cloned()
        .expect("kicked-roster");
    let mut member = accepted.state.clone();
    pair.engine
        .on_group_payload(
            &mut member,
            &pair.rng,
            gid,
            &TxPayload::GroupRoster(full.clone()),
            None,
        )
        .expect("apply-roster");
    assert!(matches!(
        pair.engine.get_conversation(&member, pair.ie_uid, pair.ie_iid, gid).expect("mem"),
        Conversation::Group(GroupQuery::GroupEstablished(ref view)) if !view.members.is_empty()
    ));
    let mut bad = full.clone();
    bad.sig.fill(0);
    let mut untouched = member.clone();
    assert!(
        pair.engine
            .on_group_payload(
                &mut untouched,
                &pair.rng,
                gid,
                &TxPayload::GroupRoster(bad),
                None
            )
            .is_err()
    );
    assert!(matches!(
        pair.engine
            .get_conversation(&untouched, pair.ie_uid, pair.ie_iid, gid)
            .expect("kept"),
        Conversation::Group(GroupQuery::GroupEstablished(_))
    ));
    let group_ref = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let write_before = owner.writes.len();
    let eph_before = owner.eph_writes.len();
    let posted = pair
        .engine
        .send_text(owner.clone(), &pair.rng, group_ref, "group-hi", None)
        .expect("gtext");
    assert!(posted.state.writes.len() > write_before);
    assert_eq!(posted.state.eph_writes.len(), eph_before);
    let polled = pair.engine.poll(&posted.state).expect("gpoll");
    assert!(polled.write_durable.iter().any(|write| {
        posted.state.writes[write_before..]
            .iter()
            .any(|mine| mine.body == write.body)
    }));
    assert!(polled.listen_durable.iter().any(|locator| {
        posted.state.writes[write_before..]
            .iter()
            .any(|mine| mine.tag == locator.tag && mine.channel == locator.channel)
    }));
    let mut heard = member.clone();
    for write in posted.state.writes[write_before..].iter().cloned() {
        heard = pair
            .engine
            .ingest_packet(heard, &pair.rng, write.channel, write.tag, &write.body)
            .expect("g-in")
            .state;
    }
    assert!(
        heard
            .bodies()
            .iter()
            .any(|tx| { matches!(&tx.payload, TxPayload::Text(text) if text.body == "group-hi") })
    );
    assert_eq!(
        pair.engine
            .ingest_packet(
                heard.clone(),
                &pair.rng,
                posted.state.writes[write_before].channel.clone(),
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                &[9; 512],
            )
            .unwrap_err(),
        EngineError::UnknownTag
    );
    let foreign = crate::protocol::v1::DurableChannel::new(
        Kind::try_from("nostr").expect("fk"),
        Address::try_from("https://other.example").expect("fa"),
    );
    assert_eq!(
        pair.engine
            .ingest_packet(
                heard.clone(),
                &pair.rng,
                foreign,
                Tag::from_bytes([2; 32]),
                &[8; 512],
            )
            .unwrap_err(),
        EngineError::UnknownTag
    );
    assert!(super::super::group::roster_body(&TxPayload::GroupLeave).is_none());
    assert!(super::super::group::roster_body(&TxPayload::GroupRoster(full.clone())).is_some());
    pair.engine
        .on_group_payload(
            &mut member,
            &pair.rng,
            gid,
            &TxPayload::GroupRoster(without_peer),
            None,
        )
        .expect("kick-roster");
    assert!(matches!(
        pair.engine
            .get_conversation(&member, pair.ie_uid, pair.ie_iid, gid)
            .expect("kicked"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    let group_ids = ConversationRef {
        user_id: pair.uid,
        identity_id: pair.iid,
        conversation_id: gid,
    };
    let named = pair
        .engine
        .set_group_name(grouped.state.clone(), &pair.rng, group_ids, "Team2")
        .expect("rename");
    assert!(matches!(
        pair.engine.get_conversation(&named.state, pair.uid, pair.iid, gid).expect("named"),
        Conversation::Group(GroupQuery::GroupEstablished(ref view)) if view.name.as_str() == "Team2"
    ));
    let left = pair
        .engine
        .delete_conversation(named.state, &pair.rng, group_ids)
        .expect("del");
    assert!(matches!(
        pair.engine
            .get_conversation(&left.state, pair.uid, pair.iid, gid)
            .expect("left"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    pair.engine
        .set_group_photo(grouped.state.clone(), &pair.rng, group_ids, None)
        .expect("photo");
    pair.engine
        .leave_group(grouped.state.clone(), &pair.rng, group_ids)
        .expect("leave");
    assert_eq!(
        pair.engine
            .set_group_name(
                accepted.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.ie_uid,
                    identity_id: pair.ie_iid,
                    conversation_id: gid,
                },
                "no",
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    assert_eq!(
        pair.engine
            .create_group(
                grouped.state.clone(),
                &pair.rng,
                pair.uid,
                pair.iid,
                &[pair.ada_ids.conversation_id, pair.ada_ids.conversation_id],
                "Z",
                None,
            )
            .unwrap_err(),
        EngineError::DuplicateMember
    );
    assert_eq!(
        pair.engine
            .create_group(
                grouped.state.clone(),
                &pair.rng,
                pair.uid,
                pair.iid,
                &[pair.ada_ids.conversation_id],
                "Z",
                Some(&[1, 2, 3]),
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let mut slim = grouped.state.clone();
    slim.persist_log.clear();
    let folded = pair.engine.fold(slim).expect("fold-g");
    pair.engine.apply_folded(&folded.snapshot).expect("apply-g");
    let mut offer = offer_state.clone();
    offer.persist_log.clear();
    let folded_offer = pair.engine.fold(offer).expect("fold-o");
    pair.engine
        .apply_folded(&folded_offer.snapshot)
        .expect("apply-o");
    let mut failed = rejected.state.clone();
    failed.persist_log.clear();
    let folded_failed = pair.engine.fold(failed).expect("fold-f");
    pair.engine
        .apply_folded(&folded_failed.snapshot)
        .expect("apply-f");
    let invite = grouped
        .state
        .bodies()
        .iter()
        .find_map(|tx| match &tx.payload {
            TxPayload::GroupInvite(inv) => Some(inv.clone()),
            _ => None,
        })
        .expect("invite");
    let mut foreign = owner.clone();
    pair.engine
        .on_group_payload(
            &mut foreign,
            &pair.rng,
            gid,
            &TxPayload::GroupInvite(invite.clone()),
            None,
        )
        .expect("not-local");
    let mut dup_offer = offer_state.clone();
    pair.engine
        .on_group_payload(
            &mut dup_offer,
            &pair.rng,
            gid,
            &TxPayload::GroupInvite(invite.clone()),
            None,
        )
        .expect("dup-offer");
    let mut opened = offer_state.clone();
    opened.drop_conversation(gid);
    let mut short = invite;
    short.group_secret_ct.clear();
    assert_eq!(
        pair.engine
            .on_group_payload(
                &mut opened,
                &pair.rng,
                gid,
                &TxPayload::GroupInvite(short),
                None
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    pair.engine
        .on_group_payload(
            &mut owner.clone(),
            &pair.rng,
            gid,
            &TxPayload::GroupAccept {
                group_id: crate::protocol::v1::ConversationId::from_bytes([9; 32]),
                send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
                eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
            },
            None,
        )
        .expect("no-accept-group");
    pair.engine
        .on_group_payload(
            &mut owner.clone(),
            &pair.rng,
            gid,
            &TxPayload::GroupAccept {
                group_id: gid,
                send_tag_key: crate::protocol::v1::TagKey::from_bytes([1; 32]),
                eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([2; 32]),
            },
            None,
        )
        .expect("empty-pending");
    pair.engine
        .on_group_payload(
            &mut owner.clone(),
            &pair.rng,
            crate::protocol::v1::ConversationId::from_bytes([8; 32]),
            &roster,
            None,
        )
        .expect("no-owner");
    let mut still_offer = offer_state.clone();
    pair.engine
        .on_group_payload(&mut still_offer, &pair.rng, gid, &roster, None)
        .expect("offer-roster");
    let mut failed_phase = left.state.clone();
    pair.engine
        .on_group_payload(&mut failed_phase, &pair.rng, gid, &roster, None)
        .expect("failed-roster");
    pair.engine
        .post_roster(
            &mut grouped.state.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: crate::protocol::v1::ConversationId::from_bytes([4; 32]),
            },
        )
        .expect("no-live-roster");
    assert!(super::super::group::live_mut(&mut offer_state.clone(), gid).is_none());
    assert!(
        super::super::group::group_phase_mut(
            &mut grouped.state.clone(),
            pair.ada_ids.conversation_id
        )
        .is_none()
    );
    assert!(
        super::super::group::group_phase_mut(
            &mut grouped.state.clone(),
            crate::protocol::v1::ConversationId::from_bytes([5; 32])
        )
        .is_none()
    );
    assert!(
        super::super::group::dm_peer(&grouped.state, pair.ada_ids.conversation_id, &[0]).is_none()
    );
    assert_eq!(
        pair.engine
            .add_group_member(
                grouped.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.uid,
                    identity_id: pair.iid,
                    conversation_id: pair.ada_ids.conversation_id,
                },
                pair.ada_ids.conversation_id,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut capped = grouped.state.clone();
    let pad_name = crate::protocol::v1::DisplayName::try_from("P").expect("pad");
    let live = super::super::group::live_mut(&mut capped, gid).expect("live");
    while live.members.len() + live.pending.len() < 32 {
        live.pending.push(super::super::party::GroupPending {
            signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(vec![
                live.pending.len() as u8
            ]),
            encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![1]),
            from_conversation_id: pair.ada_ids.conversation_id,
            name: pad_name.clone(),
            photo: None,
        });
    }
    assert_eq!(
        pair.engine
            .add_group_member(capped, &pair.rng, group_ids, pair.ada_ids.conversation_id)
            .unwrap_err(),
        EngineError::MemberCap
    );
    let prefs_none = crate::protocol::v1::ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: None,
        notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
        wake: None,
    };
    pair.engine
        .set_conversation_prefs(grouped.state.clone(), &pair.rng, group_ids, prefs_none)
        .expect("disp-none");
    let prefs_some = crate::protocol::v1::ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: Some(1),
        notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
        wake: None,
    };
    pair.engine
        .set_conversation_prefs(
            grouped.state.clone(),
            &pair.rng,
            group_ids,
            prefs_some.clone(),
        )
        .expect("disp-owner");
    pair.engine
        .set_conversation_prefs(
            grouped.state.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: pair.ada_ids.conversation_id,
            },
            prefs_some.clone(),
        )
        .expect("disp-dm");
    let group_wake = crate::protocol::v1::Wake::try_new(
        "https://push.example/g",
        &[3u8; 65],
        &[4u8; 16],
        Some(vec![9, 9, 9]),
    )
    .expect("gw");
    let mut prefs_wake = prefs_some.clone();
    prefs_wake.disappear_after = None;
    prefs_wake.wake = Some(group_wake);
    let woke = pair
        .engine
        .set_conversation_prefs(grouped.state.clone(), &pair.rng, group_ids, prefs_wake)
        .expect("gwake");
    assert_eq!(woke.pings().len(), 1);
    assert_eq!(woke.pings()[0].endpoint, "https://push.example/g");
    assert_eq!(
        pair.engine
            .set_conversation_prefs(
                accepted.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.ie_uid,
                    identity_id: pair.ie_iid,
                    conversation_id: gid,
                },
                prefs_some,
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    assert_eq!(
        pair.engine
            .kick_group_member(
                accepted.state.clone(),
                &pair.rng,
                ConversationRef {
                    user_id: pair.ie_uid,
                    identity_id: pair.ie_iid,
                    conversation_id: gid,
                },
                &[1],
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    let _ = owner;
}
