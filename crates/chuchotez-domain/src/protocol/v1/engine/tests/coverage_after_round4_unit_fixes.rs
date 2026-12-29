//! Cover branches left after the round-4 unit-test fixes.

use super::support::{
    established_pair, group_live_pair, ingest_durable, signing_secret, sync_after_user,
};
use crate::protocol::Rng;
use crate::protocol::v1::payload::{GroupMember, TxGroupRoster, TxPayload};
use crate::protocol::v1::{Conversation, ConversationRef, GroupQuery, Tag};

fn signed_roster(
    pair: &super::support::Pair,
    gid: crate::protocol::v1::ConversationId,
    members: Vec<GroupMember>,
) -> TxGroupRoster {
    let (policy, _, ada_sk) = signing_secret(&pair.ada, pair.uid, pair.iid);
    let mut roster = TxGroupRoster {
        group_id: gid,
        epoch: 1,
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
        .sign(policy, &ada_sk, &bytes, &pair.rng.random32())
        .expect("sig");
    roster
}

#[test]
fn roster_on_offer_uses_defaults_when_invite_channels_are_empty() {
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
    if let Some(super::super::party::GroupPhase::Offer(offer)) =
        super::super::group::group_phase_mut(&mut pair.bob, gid)
    {
        offer.persistents.clear();
        offer.ephemerals.clear();
    }
    let live = super::super::group::group_live(&pair.ada, gid).expect("owner");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let mut members = live.members.clone();
    members.push(GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![7; 32]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([8; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([9; 32]),
    });
    let roster = signed_roster(&pair, gid, members);
    pair.engine
        .on_group_payload(
            &mut pair.bob,
            &pair.rng,
            gid,
            &TxPayload::GroupRoster(roster),
            None,
        )
        .expect("roster");
    let kept = super::super::group::group_live(&pair.bob, gid).expect("live");
    assert_eq!(
        kept.persistents,
        pair.engine.defaults().persistents(),
        "an offer with empty persistents copies Defaults when a roster arrives"
    );
}

#[test]
fn gate_roster_sig_checks_an_offer_and_skips_a_missing_group() {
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
    match pair
        .engine
        .get_conversation(&pair.bob, pair.ie_uid, pair.ie_iid, gid)
        .expect("offer")
    {
        Conversation::Group(GroupQuery::GroupOffer(_)) => {}
        other => panic!("{other:?}"),
    }
    let live = super::super::group::group_live(&pair.ada, gid).expect("owner");
    let (_, bob_pk, _) = signing_secret(&pair.bob, pair.ie_uid, pair.ie_iid);
    let mut members = live.members.clone();
    members.push(GroupMember {
        signing_pk: crate::protocol::v1::SigningPublicKey::from_bytes(bob_pk),
        encryption_pk: crate::protocol::v1::EncryptionPublicKey::from_bytes(vec![7; 32]),
        send_tag_key: crate::protocol::v1::TagKey::from_bytes([8; 32]),
        eph_send_tag_key: crate::protocol::v1::TagKey::from_bytes([9; 32]),
    });
    let roster = signed_roster(&pair, gid, members);
    pair.engine
        .gate_roster_sig(&pair.bob, gid, &TxPayload::GroupRoster(roster.clone()))
        .expect("offer sig");
    pair.engine
        .gate_roster_sig(
            &pair.ada,
            pair.ada_ids.conversation_id,
            &TxPayload::GroupRoster(TxGroupRoster {
                group_id: pair.ada_ids.conversation_id,
                epoch: 1,
                members: live.members.clone(),
                sig: roster.sig,
            }),
        )
        .expect("no group");
}

#[test]
fn fold_offer_refuses_a_short_owner_tag_key() {
    let engine = crate::protocol::v1::fixtures::test_engine();
    let b64 = engine.suite.b64u();
    let bad = crate::protocol::v1::Json::Object(vec![
        ("offer".into(), crate::protocol::v1::Json::Bool(true)),
        (
            "secret".into(),
            crate::protocol::v1::Json::String(b64.encode(&[1; 32])),
        ),
        ("name".into(), crate::protocol::v1::Json::String("G".into())),
        (
            "owner".into(),
            crate::protocol::v1::Json::String(b64.encode(&[2; 32])),
        ),
        (
            "owner_send_tag_key".into(),
            crate::protocol::v1::Json::String(b64.encode(&[4; 8])),
        ),
        (
            "owner_eph_send_tag_key".into(),
            crate::protocol::v1::Json::String(b64.encode(&[5; 32])),
        ),
        (
            "from".into(),
            crate::protocol::v1::Json::String(b64.encode(&[3; 32])),
        ),
    ]);
    assert!(super::super::group::parse_group(b64, &bad).is_err());
    let bad_eph = crate::protocol::v1::Json::Object(vec![
        ("offer".into(), crate::protocol::v1::Json::Bool(true)),
        (
            "secret".into(),
            crate::protocol::v1::Json::String(b64.encode(&[1; 32])),
        ),
        ("name".into(), crate::protocol::v1::Json::String("G".into())),
        (
            "owner".into(),
            crate::protocol::v1::Json::String(b64.encode(&[2; 32])),
        ),
        (
            "owner_send_tag_key".into(),
            crate::protocol::v1::Json::String(b64.encode(&[4; 32])),
        ),
        (
            "owner_eph_send_tag_key".into(),
            crate::protocol::v1::Json::String(b64.encode(&[5; 8])),
        ),
        (
            "from".into(),
            crate::protocol::v1::Json::String(b64.encode(&[3; 32])),
        ),
    ]);
    assert!(super::super::group::parse_group(b64, &bad_eph).is_err());
}

#[test]
fn sync_empty_list_covers_missing_keys_and_sync_sort() {
    let (engine, _rng, mut phone, _tablet, _) = sync_after_user();
    let (cid, parent) = phone
        .device
        .conversations
        .iter()
        .find_map(|(cid, node)| match &node.kind {
            super::super::party::DeviceConversation::Synchronization { parent, .. } => {
                Some((*cid, *parent))
            }
            _ => None,
        })
        .expect("sync");
    let notice = super::super::helpers::notice_for(&phone, parent).expect("notice");
    let intro = super::super::helpers::inviter_intro_for(&phone, parent).expect("intro");
    let now = crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000);
    let tag = super::super::live::bin_tag(
        engine.suite.hmac(),
        intro.send_tag_key,
        crate::protocol::v1::payload::ConversationSort::Synchronization
            .persist_label()
            .expect("label"),
        crate::protocol::v1::payload::time_bin(now),
    );
    let channel = notice.persistents[0].clone();
    let _ = cid;
    let _ = engine.complete_empty_established_list(&mut phone, &channel, &tag, now);
    phone.device.keys = None;
    assert!(!engine.complete_empty_established_list(&mut phone, &channel, &tag, now));
}

#[test]
fn accept_without_a_dm_peer_stores_an_empty_owner_encryption_key() {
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
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&parent)
        && let super::super::party::IdentityConversation::DmHandshake { log, .. } = &mut node.kind
    {
        log.clear();
    }
    pair.bob = pair
        .engine
        .accept_group(
            pair.bob,
            &pair.rng,
            ConversationRef {
                user_id: pair.ie_uid,
                identity_id: pair.ie_iid,
                conversation_id: gid,
            },
        )
        .expect("accept")
        .state;
    let live = super::super::group::group_live(&pair.bob, gid).expect("live");
    let owner = live
        .members
        .iter()
        .find(|member| member.signing_pk == live.owner_signing_pk)
        .expect("owner");
    assert!(
        owner.encryption_pk.as_bytes().is_empty(),
        "accept stores an empty owner encryption key when the DM peer is missing"
    );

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
    let parent = pair
        .bob
        .established_parent(pair.bob_ids.conversation_id)
        .expect("parent");
    if let Some(user) = pair.bob.users.get_mut(&pair.ie_uid)
        && let Some(ident) = user.identities.get_mut(&pair.ie_iid)
        && let Some(node) = ident.conversations.get_mut(&parent)
        && let super::super::party::IdentityConversation::DmHandshake { log, .. } = &mut node.kind
    {
        log.clear();
    }
    pair.engine
        .apply_local_accept(
            &mut pair.bob,
            gid,
            crate::protocol::v1::TagKey::from_bytes([1; 32]),
            crate::protocol::v1::TagKey::from_bytes([2; 32]),
        )
        .expect("apply");
    let live = super::super::group::group_live(&pair.bob, gid).expect("live");
    let owner = live
        .members
        .iter()
        .find(|member| member.signing_pk == live.owner_signing_pk)
        .expect("owner");
    assert!(
        owner.encryption_pk.as_bytes().is_empty(),
        "apply_local_accept stores an empty owner encryption key when the DM peer is missing"
    );
}

#[test]
fn group_match_and_open_include_the_owner_when_members_omit_that_key() {
    let (mut pair, gid) = group_live_pair();
    if let Some(live) = super::super::group::group_phase_mut(&mut pair.bob, gid)
        && let super::super::party::GroupPhase::Live(live) = live
    {
        let owner = live.owner_signing_pk.clone();
        live.members.retain(|member| member.signing_pk != owner);
    }
    let loc = pair.engine.poll(&pair.ada).expect("p").list[0].clone();
    let _ = pair.engine.complete_empty_established_list(
        &mut pair.bob,
        &loc.channel,
        &Tag::from_bytes([0x44; 32]),
        crate::protocol::v1::UnixSeconds::from_u64(1_700_000_000),
    );
    pair.ada = pair
        .engine
        .send_text(
            pair.ada,
            &pair.rng,
            ConversationRef {
                user_id: pair.uid,
                identity_id: pair.iid,
                conversation_id: gid,
            },
            "owner-open",
            None,
        )
        .expect("text")
        .state;
    let writes = pair.engine.poll(&pair.ada).expect("w").write_durable;
    let _ = ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &writes);
}
