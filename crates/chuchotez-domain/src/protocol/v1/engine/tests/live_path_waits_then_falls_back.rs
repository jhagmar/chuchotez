use super::super::{Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::payload::TxPayload;
use crate::protocol::v1::{EngineError, Policy, UnlockSecret};

use super::support::ack_all;

#[test]
fn live_path_waits_then_falls_back() {
    use super::super::super::chain::{eph_mk, join, mk, seal_packet};
    use super::super::super::payload::{ConversationSort, PacketPlain, PacketXorAck};
    use super::super::{Conversation, ConversationRef, GroupQuery};
    use crate::protocol::v1::fixtures::sample_durable;
    use crate::protocol::v1::{
        Address, Defaults, EphemeralChannel, Kind, NotificationPrivacy, Tag,
    };
    let now = 1_700_000_000;
    let eph = EphemeralChannel::new(
        Kind::try_from("webrtc").expect("k"),
        Address::try_from("https://eph.example").expect("a"),
    );
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        vec![eph.clone()],
        true,
        true,
        true,
        None,
        false,
        NotificationPrivacy::Name,
    )
    .expect("def");
    let mut engine = Engine::new(test_engine().suite.clone(), defaults);
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let ticked = engine.tick(wrapped.state, now).expect("tick");
    let (created, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: cid,
    };
    let ticket_s = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice_writes: Vec<_> = engine
        .poll(&invited.state)
        .expect("p")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inviter = ack_all(&engine, invited.state);
    let ie_tick = engine.tick(EngineState::new(), now).expect("it");
    let (ie_user, ie_uid) = engine.create_user(ie_tick.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket_s)
        .expect("recv");
    let bodies: Vec<Vec<u8>> = notice_writes.iter().map(|w| w.2.clone()).collect();
    let minted = engine
        .ingest_list(
            received.state,
            &rng,
            notice_writes[0].0.clone(),
            notice_writes[0].1,
            &bodies,
        )
        .expect("ing");
    let intro_writes: Vec<_> = engine
        .poll(&minted.state)
        .expect("ip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let sent = ack_all(&engine, minted.state);
    let intro_bodies: Vec<Vec<u8>> = intro_writes.iter().map(|w| w.2.clone()).collect();
    let inv_minted = engine
        .ingest_list(
            inviter,
            &rng,
            intro_writes[0].0.clone(),
            intro_writes[0].1,
            &intro_bodies,
        )
        .expect("iing");
    let inv_intro_writes: Vec<_> = engine
        .poll(&inv_minted.state)
        .expect("iip")
        .write_durable
        .into_iter()
        .map(|w| (w.channel, w.tag, w.body))
        .collect();
    let inv_conf = ack_all(&engine, inv_minted.state);
    let ie_conf = engine
        .ingest_list(
            sent,
            &rng,
            inv_intro_writes[0].0.clone(),
            inv_intro_writes[0].1,
            &inv_intro_writes
                .iter()
                .map(|w| w.2.clone())
                .collect::<Vec<_>>(),
        )
        .expect("ieing");
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    let confirmed_ie = engine
        .confirm_established(ie_conf.state, &rng, ie_ids)
        .expect("ieconf");
    let confirmed = engine
        .confirm_established(inv_conf, &rng, ids)
        .expect("conf");
    let child = engine
        .list_conversations(&confirmed.state, uid, iid)
        .expect("list")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("child");
    let ie_child = engine
        .list_conversations(&confirmed_ie.state, ie_uid, ie_iid)
        .expect("ielist")
        .into_iter()
        .find_map(|row| match row.conversation {
            Conversation::DirectMessage(_) => Some(row.conversation_id),
            _ => None,
        })
        .expect("iechild");
    let mut ada = confirmed.state;
    let mut bob = confirmed_ie.state;
    let ada_ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: child,
    };
    let bob_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: ie_child,
    };
    assert!(ada.eph_writes.is_empty());
    let durable_before = ada.writes.len();
    ada = engine
        .send_text(ada, &rng, ada_ids, "hi", None)
        .expect("s1")
        .state;
    assert!(ada.writes.len() == durable_before);
    let first_eph = ada.eph_writes.len();
    assert!(first_eph >= 2);
    assert_eq!(ada.established(child).expect("c").live_pending.len(), 1);
    ada = engine
        .send_text(ada, &rng, ada_ids, "second", None)
        .expect("s2")
        .state;
    let text_eph = ada.eph_writes.len() - first_eph;
    assert!(text_eph < first_eph);
    assert_eq!(ada.established(child).expect("c").live_pending.len(), 2);
    bob = engine
        .send_text(bob, &rng, bob_ids, "from-bob", None)
        .expect("sb")
        .state;
    assert!(!bob.eph_writes.is_empty());
    let bob_tag = bob.eph_writes[0].tag;
    let channel = ada.eph_writes[0].channel.clone();
    let first_tag = ada.eph_writes[0].tag;
    let first_body = ada.eph_writes[0].body.clone();
    for write in ada.eph_writes.clone() {
        bob = engine
            .ingest_ephemeral_packet(bob, &rng, write.channel, write.tag, &write.body)
            .expect("eph")
            .state;
    }
    for write in ada.eph_writes.clone() {
        bob = engine
            .ingest_ephemeral_packet(bob, &rng, write.channel, write.tag, &write.body)
            .expect("eph-again")
            .state;
    }
    assert!(
        bob.bodies()
            .iter()
            .any(|tx| { matches!(&tx.payload, TxPayload::Text(text) if text.body == "hi") })
    );
    let bad = engine
        .ingest_ephemeral_packet(
            bob.clone(),
            &rng,
            channel.clone(),
            Tag::from_bytes([9; 32]),
            &first_body,
        )
        .unwrap_err();
    assert_eq!(bad, EngineError::UnknownTag);
    let bad_body = engine
        .ingest_ephemeral_packet(
            bob.clone(),
            &rng,
            channel.clone(),
            first_tag,
            &vec![0; first_body.len()],
        )
        .unwrap_err();
    assert_eq!(bad_body, EngineError::UnknownTag);
    let invitee_pk = ada
        .bodies()
        .iter()
        .find_map(|tx| match &tx.payload {
            TxPayload::InviteeIntro(intro) if tx.conversation_id == cid => {
                Some(intro.signing_pk.clone())
            }
            _ => None,
        })
        .expect("pk");
    let secret = ada.established_secret(child).expect("sec");
    let peer = join(
        engine.suite.hmac(),
        &secret,
        ConversationSort::DirectMessage,
        &invitee_pk,
    )
    .expect("join");
    let set_xor = ada.established(child).expect("c").live_pending[1].set_xor;
    let ack = seal_packet(
        &engine.suite,
        &rng,
        &eph_mk(engine.suite.hmac(), &peer),
        &PacketPlain::XorAck(PacketXorAck {
            actor_id: invitee_pk.as_bytes().to_vec(),
            packet_seq: peer.packet_seq.as_u64(),
            set_xor,
        }),
    )
    .expect("ack");
    ada = engine
        .ingest_ephemeral_packet(ada, &rng, channel.clone(), bob_tag, &ack)
        .expect("live-ack")
        .state;
    assert_eq!(ada.established(child).expect("c").live_pending.len(), 1);
    assert!(ada.established(child).expect("c").live_until.is_some());
    let mut stripped = ada.clone();
    stripped.retain_bodies(|_, body| {
        !matches!(
            body.payload,
            TxPayload::InviterIntro(_) | TxPayload::InviteeIntro(_)
        )
    });
    let stripped_writes = stripped.writes.len();
    engine
        .post_live(
            &mut stripped,
            &rng,
            child,
            &secret,
            Tag::from_bytes([1; 32]),
            &TxPayload::Confirm,
        )
        .expect("no-route");
    assert_eq!(stripped.writes.len(), stripped_writes);
    let flushed_early = engine.tick(stripped, now + 3).expect("strip-tick");
    assert_eq!(flushed_early.state.writes.len(), stripped_writes);
    let held = ada.writes.len();
    ada = engine.tick(ada, now + 2).expect("soon").state;
    assert_eq!(ada.writes.len(), held);
    ada = engine.tick(ada, now + 3).expect("due").state;
    assert!(ada.writes.len() > held);
    assert!(ada.established(child).expect("c").live_pending.is_empty());
    let durable_ch = ada.writes.last().expect("dw").channel.clone();
    let durable_tag = ada.writes.last().expect("dw").tag;
    let durable_body = ada.writes.last().expect("dw").body.clone();
    bob = engine
        .ingest_packet(bob, &rng, durable_ch.clone(), durable_tag, &durable_body)
        .expect("durable")
        .state;
    let xor = seal_packet(
        &engine.suite,
        &rng,
        &mk(engine.suite.hmac(), &peer),
        &PacketPlain::XorAck(PacketXorAck {
            actor_id: invitee_pk.as_bytes().to_vec(),
            packet_seq: 0,
            set_xor: super::super::super::chain::set_xor_for(ada.body_pairs(), child),
        }),
    )
    .expect("dxor");
    ada = engine
        .ingest_packet(ada, &rng, durable_ch, durable_tag, &xor)
        .expect("durable-ack")
        .state;
    let live_before = ada.eph_writes.len();
    ada = engine
        .send_text(ada, &rng, ada_ids, "while-live", None)
        .expect("s3")
        .state;
    assert_eq!(ada.eph_writes.len(), live_before + text_eph);
    ada.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::Notice(notice) = &mut tx.payload {
                notice.ephemerals.clear();
            }
        }
    });
    let writes_before = ada.writes.len();
    let eph_before = ada.eph_writes.len();
    ada = engine
        .send_text(ada, &rng, ada_ids, "persistent", None)
        .expect("s4")
        .state;
    assert!(ada.writes.len() > writes_before);
    assert_eq!(ada.eph_writes.len(), eph_before);
    for write in ada.writes[writes_before..].iter().cloned() {
        bob = engine
            .ingest_packet(bob, &rng, write.channel, write.tag, &write.body)
            .expect("fresh-in")
            .state;
    }
    assert!(
        bob.bodies().iter().any(|tx| {
            matches!(&tx.payload, TxPayload::Text(text) if text.body == "persistent")
        })
    );
    let secret = ada.established_secret(child).expect("sec2");
    let payload = TxPayload::Advertise {
        encaps_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![7; 32]),
    };
    let (tx_id, _, _) = engine
        .merge_tx(&mut ada, &secret, child, payload.clone())
        .expect("adv");
    ada.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::Notice(notice) = &mut tx.payload {
                notice.ephemerals = vec![eph.clone()];
            }
        }
    });
    let writes_before = ada.writes.len();
    let eph_before = ada.eph_writes.len();
    engine
        .post_live(&mut ada, &rng, child, &secret, tx_id, &payload)
        .expect("post-adv");
    assert!(ada.writes.len() > writes_before);
    assert!(ada.eph_writes.len() > eph_before);
    assert_eq!(
        engine
            .send_text(ada.clone(), &rng, ada_ids, "e\u{0301}", None)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    assert_eq!(
        engine
            .send_reaction(
                ada.clone(),
                &rng,
                ada_ids,
                crate::protocol::v1::Tag::from_bytes([1; 32]),
                &"x".repeat(33),
                true,
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let secret = ada.established_secret(child).expect("sec3");
    let bare = TxPayload::Text(crate::protocol::v1::payload::TxText {
        body: "bare".into(),
        reply_to: None,
        expire_at: None,
    });
    engine
        .merge_tx(&mut ada, &secret, child, bare)
        .expect("bare");
    let early = ada.eph_writes.len();
    ada = engine
        .send_typing(ada, &rng, ada_ids, true)
        .expect("type-on")
        .state;
    let early_writes: Vec<_> = ada.eph_writes[early..].to_vec();
    for write in early_writes {
        ada = engine
            .ingest_ephemeral_packet(ada, &rng, write.channel, write.tag, &write.body)
            .expect("type-on-in")
            .state;
    }
    ada = engine
        .set_conversation_prefs(
            ada,
            &rng,
            ada_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: false,
                send_typing: true,
                disappear_after: Some(1),
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
                wake: None,
            },
        )
        .expect("prefs")
        .state;
    ada = engine
        .set_conversation_prefs(
            ada,
            &rng,
            ada_ids,
            crate::protocol::v1::ConversationPrefs {
                read_receipts: true,
                online_visible: false,
                send_typing: true,
                disappear_after: Some(1),
                notification_privacy: crate::protocol::v1::NotificationPrivacy::Silent,
                wake: None,
            },
        )
        .expect("prefs2")
        .state;
    let stamped = engine
        .send_text(ada, &rng, ada_ids, "gone", None)
        .expect("gone");
    assert!(stamped.pings().is_empty());
    ada = stamped.state;
    let target = crate::protocol::v1::Tag::from_bytes([8; 32]);
    ada = engine
        .edit_message(ada, &rng, ada_ids, target, "edited")
        .expect("ed")
        .state;
    ada = engine
        .remove_message(ada, &rng, ada_ids, target)
        .expect("rm")
        .state;
    ada = engine
        .send_reaction(ada, &rng, ada_ids, target, "ok", true)
        .expect("rx")
        .state;
    ada = engine
        .send_read(ada, &rng, ada_ids, target)
        .expect("rd")
        .state;
    ada = engine
        .send_delivered(ada, &rng, ada_ids, target)
        .expect("dv")
        .state;
    assert_eq!(
        engine
            .set_group_name(ada.clone(), &rng, ada_ids, "Ada")
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .set_group_photo(ada.clone(), &rng, ada_ids, None)
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mark = ada.eph_writes.len();
    ada = engine
        .send_typing(ada, &rng, ada_ids, false)
        .expect("type")
        .state;
    ada = engine
        .send_presence(ada, &rng, ada_ids)
        .expect("pres")
        .state;
    let signals: Vec<_> = ada.eph_writes[mark..].to_vec();
    for write in signals {
        ada = engine
            .ingest_ephemeral_packet(ada, &rng, write.channel, write.tag, &write.body)
            .expect("sig")
            .state;
    }
    let _ = engine
        .get_conversation(&ada, uid, iid, child)
        .expect("view");
    let view = engine.dm_view(&ada, child);
    assert!(view.messages.iter().any(|item| {
        matches!(&item.item, super::super::ChatItem::Text(text) if text.body == "hi")
            && !item.sender.as_bytes().is_empty()
    }));
    assert!(view.messages.iter().any(|item| {
        matches!(&item.item, super::super::ChatItem::Text(text) if text.body == "bare")
            && item.sender.as_bytes().is_empty()
    }));
    assert!(view.typing.is_some());
    assert!(view.presence.is_some());
    ada = engine.tick(ada, now + 4).expect("expire").state;
    let view = engine.dm_view(&ada, child);
    let mut saw_hi = false;
    for item in &view.messages {
        if let super::super::ChatItem::Text(text) = &item.item {
            assert_ne!(text.body, "gone");
            if text.body == "hi" {
                saw_hi = true;
            }
        }
    }
    assert!(saw_hi);
    ada = engine.tick(ada, now + 12).expect("clear").state;
    let view = engine.dm_view(&ada, child);
    assert!(view.typing.is_none());
    assert!(view.presence.is_some());
    let wake = crate::protocol::v1::Wake::try_new(
        "https://push.example/x",
        &[3u8; 65],
        &[4u8; 16],
        Some(vec![9, 9, 9]),
    )
    .expect("wake");
    ada.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::InviteeIntro(intro) = &mut tx.payload {
                intro.prefs.wake = Some(wake.clone());
            }
        }
    });
    let pinged = engine
        .send_text(ada, &rng, ada_ids, "ping", None)
        .expect("ping");
    assert_eq!(pinged.pings().len(), 1);
    assert_eq!(pinged.pings()[0].endpoint, "https://push.example/x");
    let posts = Engine::ping_posts(pinged.pings());
    assert_eq!(posts.len(), 1);
    assert!(posts[0].body.is_empty());
    assert!(
        Engine::ping_posts(&[super::super::PingTarget {
            endpoint: "http://push.example/x".into(),
            p256dh: [3; 65],
            auth: [4; 16],
            vapid_pk: None,
        }])
        .is_empty()
    );
    bob.edit_bodies(|txs| {
        for tx in txs.values_mut() {
            if let TxPayload::InviterIntro(intro) = &mut tx.payload {
                intro.prefs.wake = Some(wake.clone());
            }
        }
    });
    let bob_ping = engine
        .send_text(bob, &rng, bob_ids, "pong", None)
        .expect("pong");
    assert_eq!(bob_ping.pings().len(), 1);
    let sent = engine
        .send_media(
            pinged.state,
            &rng,
            ada_ids,
            &[super::super::MediaDraft {
                media_bytes: b"blob".to_vec(),
                mime: "image/png".into(),
                filename: "a.png".into(),
                kind: crate::protocol::v1::Kind::try_from("s3").expect("k"),
                address: crate::protocol::v1::Address::try_from("https://files.example")
                    .expect("a"),
            }],
            None,
            Some("cap"),
        )
        .expect("media");
    let put = sent
        .state
        .blob_puts
        .iter()
        .find(|put| put.body != b"blob")
        .expect("put")
        .clone();
    assert_ne!(put.body, b"blob");
    assert_eq!(put.kind.as_str(), "s3");
    assert_eq!(put.address.as_str(), "https://files.example");
    let mut hash = None;
    let mut saw_other = false;
    for tx in sent.state.bodies().iter() {
        match &tx.payload {
            TxPayload::Media(media) if media.filename == "a.png" => hash = Some(media.hash),
            _ => saw_other = true,
        }
    }
    assert!(saw_other);
    let hash = hash.expect("hash");
    let plain = engine
        .open_media(&sent.state, child, hash, &put.body)
        .expect("open");
    assert_eq!(plain, b"blob");
    assert_eq!(
        engine
            .open_media(&sent.state, child, hash, &[0; 4])
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let mut corrupt = put.body.clone();
    *corrupt.last_mut().expect("tail") ^= 1;
    assert_eq!(
        engine
            .open_media(&sent.state, child, hash, &corrupt)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let mut flipped = put.body.clone();
    flipped[12] ^= 1;
    assert_eq!(
        engine
            .open_media(&sent.state, child, hash, &flipped)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let before = engine.poll(&sent.state).expect("poll");
    let put_tag = put.tag;
    assert!(before.blob_put.iter().any(|item| item.tag == put_tag));
    let acked = engine
        .write_blob_ack(
            sent.state,
            put.kind.clone(),
            put.address.clone(),
            put.tag,
            &put.body,
        )
        .expect("ack");
    let after = engine.poll(&acked.state).expect("poll2");
    assert!(after.blob_get.iter().any(|get| get.tag == put.tag));
    let eph_mark = acked.state.eph_writes.len();
    let (grouped, gid) = engine
        .create_group(acked.state, &rng, uid, iid, &[child], "Team", None)
        .expect("group");
    let group_ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: gid,
    };
    let mut webp = vec![0u8; 12];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    let pictured = engine
        .set_group_photo(grouped.state.clone(), &rng, group_ids, Some(&webp))
        .expect("gpic");
    let before_group = engine
        .get_conversation(&pictured.state, uid, iid, gid)
        .expect("before-g");
    let mut snap_state = pictured.state;
    snap_state.persist_log.clear();
    let folded = engine.fold(snap_state).expect("fold-g");
    let restored = engine.apply_folded(&folded.snapshot).expect("apply-g");
    assert_eq!(
        engine
            .get_conversation(&restored, uid, iid, gid)
            .expect("after-g"),
        before_group
    );
    engine
        .send_text(restored, &rng, group_ids, "after-fold", None)
        .expect("keep");
    assert!(matches!(
        engine
            .get_conversation(&grouped.state, uid, iid, gid)
            .expect("gq"),
        Conversation::Group(GroupQuery::GroupEstablished(_))
    ));
    assert_eq!(
        engine
            .add_group_member(
                grouped.state.clone(),
                &rng,
                ConversationRef {
                    user_id: uid,
                    identity_id: iid,
                    conversation_id: gid,
                },
                child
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
        engine
            .kick_group_member(
                grouped.state.clone(),
                &rng,
                ConversationRef {
                    user_id: uid,
                    identity_id: iid,
                    conversation_id: gid,
                },
                &pending_pk,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    let mut again = grouped.state.clone();
    again.ensure_identity(uid, crate::protocol::v1::IdentityId::from_bytes([7; 32]));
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
    engine
        .add_group_member(
            again,
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: gid,
            },
            child,
        )
        .expect("add-member");
    let mut bob = bob_ping.state;
    for write in grouped.state.eph_writes[eph_mark..].iter().cloned() {
        bob = engine
            .ingest_ephemeral_packet(bob, &rng, write.channel, write.tag, &write.body)
            .expect("invite-eph")
            .state;
    }
    assert!(matches!(
        engine
            .get_conversation(&bob, ie_uid, ie_iid, gid)
            .expect("offer"),
        Conversation::Group(GroupQuery::GroupOffer(_))
    ));
    let offer_state = bob.clone();
    let _dropped = engine
        .kick_group_member(
            bob.clone(),
            &rng,
            ConversationRef {
                user_id: ie_uid,
                identity_id: ie_iid,
                conversation_id: gid,
            },
            &[1],
        )
        .expect("drop-offer");
    let rejected = engine
        .reject_group(
            bob.clone(),
            &rng,
            ConversationRef {
                user_id: ie_uid,
                identity_id: ie_iid,
                conversation_id: gid,
            },
        )
        .expect("rej");
    assert!(matches!(
        engine
            .get_conversation(&rejected.state, ie_uid, ie_iid, gid)
            .expect("rej-q"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    let eph_before_accept = bob.eph_writes.len();
    let accepted = engine
        .accept_group(
            bob,
            &rng,
            ConversationRef {
                user_id: ie_uid,
                identity_id: ie_iid,
                conversation_id: gid,
            },
        )
        .expect("acc");
    let mut owner = grouped.state.clone();
    for write in accepted.state.eph_writes[eph_before_accept..]
        .iter()
        .cloned()
    {
        owner = engine
            .ingest_ephemeral_packet(owner, &rng, write.channel, write.tag, &write.body)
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
        engine
            .add_group_member(
                owner.clone(),
                &rng,
                ConversationRef {
                    user_id: uid,
                    identity_id: iid,
                    conversation_id: gid,
                },
                child,
            )
            .unwrap_err(),
        EngineError::WrongPhase
    );
    assert_eq!(
        engine
            .add_group_member(
                accepted.state.clone(),
                &rng,
                ConversationRef {
                    user_id: ie_uid,
                    identity_id: ie_iid,
                    conversation_id: gid,
                },
                child,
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
    let kicked_owner = engine
        .kick_group_member(
            owner.clone(),
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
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
    engine
        .on_group_payload(
            &mut member,
            &rng,
            gid,
            &TxPayload::GroupRoster(full.clone()),
            None,
        )
        .expect("apply-roster");
    assert!(matches!(
        engine.get_conversation(&member, ie_uid, ie_iid, gid).expect("mem"),
        Conversation::Group(GroupQuery::GroupEstablished(ref view)) if !view.members.is_empty()
    ));
    let mut bad = full.clone();
    bad.sig.fill(0);
    let mut untouched = member.clone();
    assert!(
        engine
            .on_group_payload(
                &mut untouched,
                &rng,
                gid,
                &TxPayload::GroupRoster(bad),
                None
            )
            .is_err()
    );
    assert!(matches!(
        engine
            .get_conversation(&untouched, ie_uid, ie_iid, gid)
            .expect("kept"),
        Conversation::Group(GroupQuery::GroupEstablished(_))
    ));
    let group_ref = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: gid,
    };
    let write_before = owner.writes.len();
    let eph_before = owner.eph_writes.len();
    let posted = engine
        .send_text(owner.clone(), &rng, group_ref, "group-hi", None)
        .expect("gtext");
    assert!(posted.state.writes.len() > write_before);
    assert_eq!(posted.state.eph_writes.len(), eph_before);
    let polled = engine.poll(&posted.state).expect("gpoll");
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
        heard = engine
            .ingest_packet(heard, &rng, write.channel, write.tag, &write.body)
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
        engine
            .ingest_packet(
                heard.clone(),
                &rng,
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
        engine
            .ingest_packet(
                heard.clone(),
                &rng,
                foreign,
                Tag::from_bytes([2; 32]),
                &[8; 512],
            )
            .unwrap_err(),
        EngineError::UnknownTag
    );
    assert!(super::super::group::roster_body(&TxPayload::GroupLeave).is_none());
    assert!(super::super::group::roster_body(&TxPayload::GroupRoster(full.clone())).is_some());
    engine
        .on_group_payload(
            &mut member,
            &rng,
            gid,
            &TxPayload::GroupRoster(without_peer),
            None,
        )
        .expect("kick-roster");
    assert!(matches!(
        engine
            .get_conversation(&member, ie_uid, ie_iid, gid)
            .expect("kicked"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    let group_ids = ConversationRef {
        user_id: uid,
        identity_id: iid,
        conversation_id: gid,
    };
    let named = engine
        .set_group_name(grouped.state.clone(), &rng, group_ids, "Team2")
        .expect("rename");
    assert!(matches!(
        engine.get_conversation(&named.state, uid, iid, gid).expect("named"),
        Conversation::Group(GroupQuery::GroupEstablished(ref view)) if view.name.as_str() == "Team2"
    ));
    let left = engine
        .delete_conversation(named.state, group_ids)
        .expect("del");
    assert!(matches!(
        engine
            .get_conversation(&left.state, uid, iid, gid)
            .expect("left"),
        Conversation::Group(GroupQuery::GroupFailed(_))
    ));
    engine
        .set_group_photo(grouped.state.clone(), &rng, group_ids, None)
        .expect("photo");
    engine
        .leave_group(grouped.state.clone(), &rng, group_ids)
        .expect("leave");
    assert_eq!(
        engine
            .set_group_name(
                accepted.state.clone(),
                &rng,
                ConversationRef {
                    user_id: ie_uid,
                    identity_id: ie_iid,
                    conversation_id: gid,
                },
                "no",
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    assert_eq!(
        engine
            .create_group(
                grouped.state.clone(),
                &rng,
                uid,
                iid,
                &[child, child],
                "Z",
                None,
            )
            .unwrap_err(),
        EngineError::DuplicateMember
    );
    assert_eq!(
        engine
            .create_group(
                grouped.state.clone(),
                &rng,
                uid,
                iid,
                &[child],
                "Z",
                Some(&[1, 2, 3]),
            )
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    let mut slim = grouped.state.clone();
    slim.persist_log.clear();
    let folded = engine.fold(slim).expect("fold-g");
    engine.apply_folded(&folded.snapshot).expect("apply-g");
    let mut offer = offer_state.clone();
    offer.persist_log.clear();
    let folded_offer = engine.fold(offer).expect("fold-o");
    engine
        .apply_folded(&folded_offer.snapshot)
        .expect("apply-o");
    let mut failed = rejected.state.clone();
    failed.persist_log.clear();
    let folded_failed = engine.fold(failed).expect("fold-f");
    engine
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
    engine
        .on_group_payload(
            &mut foreign,
            &rng,
            gid,
            &TxPayload::GroupInvite(invite.clone()),
            None,
        )
        .expect("not-local");
    let mut dup_offer = offer_state.clone();
    engine
        .on_group_payload(
            &mut dup_offer,
            &rng,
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
        engine
            .on_group_payload(&mut opened, &rng, gid, &TxPayload::GroupInvite(short), None)
            .unwrap_err(),
        EngineError::MalformedPayload
    );
    engine
        .on_group_payload(
            &mut owner.clone(),
            &rng,
            gid,
            &TxPayload::GroupAccept {
                group_id: crate::protocol::v1::ConversationId::from_bytes([9; 32]),
            },
            None,
        )
        .expect("no-accept-group");
    engine
        .on_group_payload(
            &mut owner.clone(),
            &rng,
            gid,
            &TxPayload::GroupAccept { group_id: gid },
            None,
        )
        .expect("empty-pending");
    engine
        .on_group_payload(
            &mut owner.clone(),
            &rng,
            crate::protocol::v1::ConversationId::from_bytes([8; 32]),
            &roster,
            None,
        )
        .expect("no-owner");
    let mut still_offer = offer_state.clone();
    engine
        .on_group_payload(&mut still_offer, &rng, gid, &roster, None)
        .expect("offer-roster");
    let mut failed_phase = left.state.clone();
    engine
        .on_group_payload(&mut failed_phase, &rng, gid, &roster, None)
        .expect("failed-roster");
    engine
        .post_roster(
            &mut grouped.state.clone(),
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: crate::protocol::v1::ConversationId::from_bytes([4; 32]),
            },
        )
        .expect("no-live-roster");
    assert!(super::super::group::live_mut(&mut offer_state.clone(), gid).is_none());
    assert!(super::super::group::group_phase_mut(&mut grouped.state.clone(), child).is_none());
    assert!(
        super::super::group::group_phase_mut(
            &mut grouped.state.clone(),
            crate::protocol::v1::ConversationId::from_bytes([5; 32])
        )
        .is_none()
    );
    assert!(super::super::group::dm_peer(&grouped.state, child, &[0]).is_none());
    assert_eq!(
        engine
            .add_group_member(
                grouped.state.clone(),
                &rng,
                ConversationRef {
                    user_id: uid,
                    identity_id: iid,
                    conversation_id: child,
                },
                child,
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
            from_conversation_id: child,
            name: pad_name.clone(),
            photo: None,
        });
    }
    assert_eq!(
        engine
            .add_group_member(capped, &rng, group_ids, child)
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
    engine
        .set_conversation_prefs(grouped.state.clone(), &rng, group_ids, prefs_none)
        .expect("disp-none");
    let prefs_some = crate::protocol::v1::ConversationPrefs {
        read_receipts: true,
        online_visible: false,
        send_typing: true,
        disappear_after: Some(1),
        notification_privacy: crate::protocol::v1::NotificationPrivacy::Name,
        wake: None,
    };
    engine
        .set_conversation_prefs(grouped.state.clone(), &rng, group_ids, prefs_some.clone())
        .expect("disp-owner");
    engine
        .set_conversation_prefs(
            grouped.state.clone(),
            &rng,
            ConversationRef {
                user_id: uid,
                identity_id: iid,
                conversation_id: child,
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
    let woke = engine
        .set_conversation_prefs(grouped.state.clone(), &rng, group_ids, prefs_wake)
        .expect("gwake");
    assert_eq!(woke.pings().len(), 1);
    assert_eq!(woke.pings()[0].endpoint, "https://push.example/g");
    assert_eq!(
        engine
            .set_conversation_prefs(
                accepted.state.clone(),
                &rng,
                ConversationRef {
                    user_id: ie_uid,
                    identity_id: ie_iid,
                    conversation_id: gid,
                },
                prefs_some,
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    assert_eq!(
        engine
            .kick_group_member(
                accepted.state.clone(),
                &rng,
                ConversationRef {
                    user_id: ie_uid,
                    identity_id: ie_iid,
                    conversation_id: gid,
                },
                &[1],
            )
            .unwrap_err(),
        EngineError::NotOwner
    );
    let _ = owner;
}
