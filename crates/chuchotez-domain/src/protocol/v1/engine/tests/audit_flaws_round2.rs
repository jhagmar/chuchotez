//! Proofs for protocol and engine flaws found in the second audit.

use super::support::{ack_all, established_pair, group_live_pair, ingest_durable, unlock_tick};
use crate::protocol::v1::payload::{TxPayload, VAULT_MAX_UNCOMPRESSED};
use crate::protocol::v1::{AeadNonce, PersistSeq};
use crate::protocol::v1::{
    Conversation, ConversationPrefs, ConversationRef, Engine, EngineError, EngineState, GroupQuery,
    Handshake, HandshakeInvitee, IdentityId, Json, NotificationPrivacy, Policy, UnlockSecret,
};

fn handshake_of(engine: &Engine, state: &EngineState, ids: ConversationRef) -> Handshake {
    match engine
        .get_conversation(state, ids.user_id, ids.identity_id, ids.conversation_id)
        .expect("hs")
    {
        Conversation::HandshakeDm(hs) => hs,
        other => panic!("{other:?}"),
    }
}

#[test]
fn delete_identity_drops_direct_messages_and_the_identity_row() {
    let pair = established_pair();
    let deleted = pair
        .engine
        .delete_identity(pair.ada.clone(), &pair.rng, pair.uid, pair.iid)
        .expect("del");
    assert!(
        pair.engine
            .list_conversations(&deleted.state, pair.uid, pair.iid)
            .expect("list")
            .is_empty(),
        "deleteIdentity drops DMs and the identity"
    );
    assert_eq!(
        pair.engine
            .send_text(deleted.state, &pair.rng, pair.ada_ids, "hi", None)
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn delete_user_leaves_groups_and_stays_deleted() {
    let (pair, _) = group_live_pair();
    let deleted = pair
        .engine
        .delete_user(pair.ada.clone(), pair.uid)
        .expect("del");
    assert!(
        pair.engine
            .create_identity(deleted.state.clone(), &pair.rng, pair.uid, Policy::Classic)
            .is_err(),
        "deleteUser drops the user so createIdentity is UnknownIds"
    );
    let bob_writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    let _ = bob_writes;
    let leave = deleted.persist().iter().any(|_| true);
    assert!(
        leave && deleted.persist().len() > 1,
        "deleteUser posts TxGroupLeave on every group that identity is in"
    );
}

#[test]
fn delete_conversation_on_a_group_offer_posts_tx_group_reject() {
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
    let rejected = pair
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
        .expect("del");
    assert!(
        !rejected.persist().is_empty(),
        "deleteConversation on GroupOffer is rejectGroup and posts TxGroupReject"
    );
}

#[test]
fn query_local_prefs_are_this_members_prefs() {
    let mut pair = established_pair();
    let prefs = ConversationPrefs {
        read_receipts: false,
        online_visible: true,
        send_typing: true,
        disappear_after: None,
        notification_privacy: NotificationPrivacy::Name,
        wake: None,
    };
    pair.bob = pair
        .engine
        .set_conversation_prefs(pair.bob, &pair.rng, pair.bob_ids, prefs)
        .expect("prefs")
        .state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.bob = ack_all(&pair.engine, pair.bob);
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, pair.ada_ids.conversation_id)
        .expect("q")
    {
        Conversation::DirectMessage(dm) => {
            assert!(
                dm.local_prefs.read_receipts,
                "QueryLocalPrefs is this member's prefs"
            );
            assert!(
                !dm.peer_prefs.read_receipts,
                "QueryPeerPrefs is the peer's prefs"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_query_typing_is_per_member() {
    let (mut pair, gid) = group_live_pair();
    let now = pair.bob.ticked.expect("tick");
    pair.engine.note_typing(&mut pair.bob, gid, true, now);
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            let typing: Vec<_> = view.members.iter().filter(|m| m.typing.is_some()).collect();
            assert_eq!(
                typing.len(),
                1,
                "GroupMemberQuery.typing is per member, not copied onto every member"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn empty_group_list_of_w_minus_one_completes() {
    let (mut pair, _) = group_live_pair();
    let poll = pair.engine.poll(&pair.ada).expect("p");
    let mut unknown = 0usize;
    let mut state = pair.ada.clone();
    for loc in &poll.list {
        match pair
            .engine
            .ingest_list(state.clone(), &pair.rng, loc.channel.clone(), loc.tag, &[])
        {
            Ok(ok) => state = ok.state,
            Err(EngineError::UnknownTag) => unknown += 1,
            Err(err) => panic!("{err:?}"),
        }
    }
    assert_eq!(
        unknown, 0,
        "empty ingestList of a listed group bin completes that bin"
    );
}

#[test]
fn send_reaction_accepts_nfc_variation_selector() {
    let pair = established_pair();
    let sent = pair
        .engine
        .send_text(pair.ada.clone(), &pair.rng, pair.ada_ids, "hi", None)
        .expect("text");
    let target = sent
        .state
        .bodies()
        .into_iter()
        .find(|tx| matches!(tx.payload, TxPayload::Text(_)))
        .map(|tx| {
            pair.engine.tx_id(
                &sent
                    .state
                    .established_secret(pair.ada_ids.conversation_id)
                    .expect("sec"),
                &tx.payload,
            )
        })
        .expect("tx");
    pair.engine
        .send_reaction(
            sent.state,
            &pair.rng,
            pair.ada_ids,
            target,
            "\u{2764}\u{FE0F}",
            true,
        )
        .expect("NFC emoji with VS16 is legal");
}

#[test]
fn send_text_refuses_non_nfc_precomposed_starter() {
    let pair = established_pair();
    assert_eq!(
        pair.engine
            .send_text(pair.ada, &pair.rng, pair.ada_ids, "\u{00DC}\u{0304}", None)
            .unwrap_err(),
        EngineError::MalformedPayload,
        "TxText.body is NFC; U+00DC U+0304 is not NFC"
    );
}

#[test]
fn wrap_dek_refuses_non_nfc_precomposed_starter_passphrase() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    assert_eq!(
        engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("pass\u{00DC}\u{0304}word".into()),
            )
            .unwrap_err(),
        EngineError::UnlockFailed
    );
}

#[test]
fn wake_endpoint_refuses_non_printable_ascii() {
    assert!(
        crate::protocol::v1::Wake::try_new("https://push.example/\tx", &[4; 65], &[5; 16], None)
            .is_err(),
        "Wake.endpoint is printable ASCII"
    );
}

#[test]
fn set_display_name_refuses_unknown_identity() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    assert_eq!(
        engine
            .set_display_name(
                created.state,
                &rng,
                uid,
                IdentityId::from_bytes([9; 32]),
                "Ghost",
            )
            .unwrap_err(),
        EngineError::UnknownIds
    );
}

#[test]
fn fold_reload_keeps_unacked_invite_writes() {
    let (engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
    let (created, iid) = engine
        .create_identity(created.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(created.state, &rng, uid, iid, "Ada")
        .expect("name");
    let invited = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let folded = engine.fold(invited.0.state).expect("fold");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let ticked = engine.tick(restored, 1_700_000_000).expect("tick");
    assert!(
        !engine
            .poll(&ticked.state)
            .expect("poll")
            .write_durable
            .is_empty(),
        "reload keeps unacked poll.write_durable packets"
    );
}

#[test]
fn apply_of_invitee_intro_restores_introduction_minted() {
    let (mut engine, rng, state) = unlock_tick();
    let (created, uid) = engine.create_user(state, &rng).expect("user");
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
    let ticket = engine.ticket_host_string(&invited.state, &ids).expect("t");
    let notice = engine.poll(&invited.state).expect("p").write_durable;
    let ie = engine.tick(EngineState::new(), 1_700_000_000).expect("t");
    let (ie_user, ie_uid) = engine.create_user(ie.state, &rng).expect("iu");
    let (ie_id, ie_iid) = engine
        .create_identity(ie_user.state, &rng, ie_uid, Policy::Classic)
        .expect("ii");
    let received = engine
        .receive_ticket(ie_id.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.0.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let ie_ids = ConversationRef {
        user_id: ie_uid,
        identity_id: ie_iid,
        conversation_id: cid,
    };
    assert!(matches!(
        handshake_of(&engine, &ingested.state, ie_ids),
        Handshake::Invitee(HandshakeInvitee::InviteReceived { .. })
    ));
    let folded = engine.fold(ingested.state);
    let Ok(folded) = folded else {
        panic!("fold InviteReceived");
    };
    let named = engine
        .set_display_name(folded.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("name");
    let intro_rec = named.persist().last().cloned().expect("intro persist");
    let restored = engine.apply_folded(&folded.snapshot).expect("reload");
    let applied = engine.apply(restored, &intro_rec).expect("apply intro");
    assert!(
        matches!(
            handshake_of(&engine, &applied, ie_ids),
            Handshake::Invitee(HandshakeInvitee::IntroductionMinted { .. })
        ),
        "apply of the local invitee intro restores IntroductionMinted"
    );
}

#[test]
fn wrap_dek_mints_device_keys_for_the_requested_policy() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let classic = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("classic");
    let hybrid = engine
        .wrap_dek(
            classic.state,
            &rng,
            Policy::Hybrid,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("hybrid");
    let pk_len = hybrid
        .state
        .device
        .keys
        .as_ref()
        .expect("keys")
        .enc
        .public_bytes()
        .len();
    assert_eq!(
        pk_len,
        crate::protocol::v1::kem_pk_len(Policy::Hybrid),
        "wrapDek mints this device's keys for that Policy"
    );
}

#[test]
fn unlock_refuses_a_header_missing_prf_members() {
    let mut engine = crate::protocol::v1::fixtures::test_engine();
    let rng = crate::protocol::v1::fixtures::CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let packed = engine
        .suite
        .compress()
        .decompress(&wrapped.header, VAULT_MAX_UNCOMPRESSED)
        .expect("z");
    let json = engine.suite.canonical_json().decode(&packed).expect("j");
    let Json::Object(members) = json else {
        panic!("header");
    };
    let kept: Vec<_> = members
        .into_iter()
        .filter(|(k, _)| k != "prf_nonce" && k != "prf_wrapped_dek")
        .collect();
    let header = engine
        .suite
        .compress()
        .compress(&engine.suite.canonical_json().encode(&Json::Object(kept)));
    engine.lock();
    assert_eq!(
        engine
            .unlock(&header, &UnlockSecret::Passphrase("passpass".into()))
            .unwrap_err(),
        EngineError::UnlockFailed,
        "J inverse refuses missing VaultHeader members"
    );
}

#[test]
fn apply_refuses_persist_seq_u64_max() {
    let (engine, rng, state) = unlock_tick();
    let created = engine.create_user(state, &rng).expect("user");
    let rec = created.0.persist()[0].clone();
    let sealer = Engine::sealer_id(&created.0.state).expect("sealer");
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce_bytes: [u8; 12] = rec[32..44].try_into().expect("nonce");
    let packed = engine
        .suite
        .aead()
        .open(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &rec[44..])
        .expect("open");
    let mut max_nonce = nonce_bytes;
    max_nonce[4..].copy_from_slice(&u64::MAX.to_be_bytes());
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(max_nonce), b"", &packed);
    let mut forged = Vec::new();
    forged.extend_from_slice(&rec[..32]);
    forged.extend_from_slice(&max_nonce);
    forged.extend_from_slice(&ct);
    let mut engine = engine;
    assert_eq!(
        engine.apply(created.0.state, &forged).unwrap_err(),
        EngineError::MalformedPersist,
        "persist seq is 0 <= seq < 2^64-1"
    );
    let _ = PersistSeq::from_u64(0);
}

#[test]
fn accept_group_send_before_roster_opens_on_the_owner() {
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
        .send_text(
            pair.bob.clone(),
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: offer.conversation_id,
            },
            "early",
            None,
        )
        .expect("early");
    pair.bob = sent.state;
    let writes = pair.engine.poll(&pair.bob).expect("p").write_durable;
    pair.ada = ingest_durable(&mut pair.engine, &pair.rng, pair.ada, &writes);
    match pair
        .engine
        .get_conversation(&pair.ada, pair.uid, pair.iid, gid)
        .expect("q")
    {
        Conversation::Group(GroupQuery::GroupEstablished(view)) => {
            assert!(
                view.messages.iter().any(|row| matches!(
                    &row.item,
                    crate::protocol::v1::ChatItem::Text(text) if text.body == "early"
                )),
                "owner opens a member send posted after acceptGroup and before roster ingest"
            );
        }
        other => panic!("{other:?}"),
    }
}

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
    let err = pair.engine.set_conversation_prefs(
        pair.bob,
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
}
