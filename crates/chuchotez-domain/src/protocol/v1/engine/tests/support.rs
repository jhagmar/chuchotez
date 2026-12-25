use super::super::{Conversation, ConversationRef, Engine, EngineState};
use crate::protocol::v1::fixtures::{CounterRng, test_engine};
use crate::protocol::v1::{IdentityId, Policy, UnlockSecret, UserId};

pub(super) fn ack_all(engine: &Engine, mut state: EngineState) -> EngineState {
    loop {
        let poll = engine.poll(&state).expect("p");
        if poll.write_durable.is_empty() {
            return state;
        }
        for w in poll.write_durable {
            state = engine
                .write_ack(state, w.channel, w.tag, &w.body)
                .expect("ack")
                .state;
        }
    }
}

pub(super) struct Pair {
    pub engine: Engine,
    pub rng: CounterRng,
    pub ada: EngineState,
    pub bob: EngineState,
    pub ada_ids: ConversationRef,
    pub bob_ids: ConversationRef,
    pub uid: UserId,
    pub iid: IdentityId,
    pub ie_uid: UserId,
    pub ie_iid: IdentityId,
}

pub(super) fn established_pair() -> Pair {
    established_pair_with(test_engine())
}

pub(super) fn established_pair_with(mut engine: Engine) -> Pair {
    let rng = CounterRng::new();
    let wrapped = engine
        .wrap_dek(
            EngineState::new(),
            &rng,
            Policy::Classic,
            &UnlockSecret::Passphrase("passpass".into()),
        )
        .expect("wrap");
    let now = 1_700_000_000;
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
    Pair {
        engine,
        rng,
        ada: confirmed.state,
        bob: confirmed_ie.state,
        ada_ids: ConversationRef {
            user_id: uid,
            identity_id: iid,
            conversation_id: child,
        },
        bob_ids: ConversationRef {
            user_id: ie_uid,
            identity_id: ie_iid,
            conversation_id: ie_child,
        },
        uid,
        iid,
        ie_uid,
        ie_iid,
    }
}

pub(super) fn signing_secret(
    state: &EngineState,
    user_id: UserId,
    identity_id: IdentityId,
) -> (Policy, Vec<u8>, Vec<u8>) {
    state
        .bodies()
        .into_iter()
        .find_map(|tx| match tx.payload {
            crate::protocol::v1::payload::TxPayload::EngineCreateIdentity {
                user_id: u,
                identity_id: i,
                policy,
                signing,
                ..
            } if u == user_id && i == identity_id => Some((
                policy,
                signing.public_bytes().to_vec(),
                signing.secret_bytes().to_vec(),
            )),
            _ => None,
        })
        .expect("identity")
}

pub(super) fn ingest_durable(
    engine: &mut Engine,
    rng: &CounterRng,
    mut state: EngineState,
    writes: &[crate::protocol::v1::DurableWrite],
) -> EngineState {
    for w in writes {
        if let Ok(ok) = engine.ingest_packet(state.clone(), rng, w.channel.clone(), w.tag, &w.body)
        {
            state = ok.state;
        }
    }
    state
}

pub(super) fn seal_dm_packet(
    engine: &Engine,
    state: &EngineState,
    rng: &CounterRng,
    cid: crate::protocol::v1::ConversationId,
    packet_tx_id: crate::protocol::v1::Tag,
    body: &crate::protocol::v1::payload::DurableBody,
) -> (
    crate::protocol::v1::DurableChannel,
    crate::protocol::v1::Tag,
    Vec<Vec<u8>>,
) {
    use crate::protocol::v1::chain::{
        join, mk, next_fragment, packed_tx, seal_packet, set_xor_for,
    };
    use crate::protocol::v1::payload::ConversationSort;
    let secret = state.established_secret(cid).expect("secret");
    let (actor, signing) = super::super::live::local_material(engine, state, cid).expect("actor");
    let chain = state
        .established(cid)
        .and_then(|c| c.send.get(&actor).cloned())
        .unwrap_or_else(|| {
            join(
                engine.suite.hmac(),
                &secret,
                ConversationSort::DirectMessage,
                &signing,
            )
            .expect("join")
        });
    let mut packed = packed_tx(&engine.suite, body);
    let set_xor = set_xor_for(state.body_pairs(), cid);
    let mut chain = chain;
    let mut sealed = Vec::new();
    let mut frag_i = 0u64;
    loop {
        let (plain, n) = next_fragment(
            &engine.suite,
            &packed,
            packet_tx_id,
            set_xor,
            chain.packet_seq.as_u64(),
            frag_i,
            actor.as_bytes(),
        )
        .expect("frag");
        let finished = matches!(
            plain,
            crate::protocol::v1::payload::PacketPlain::TxFragLast(_)
        );
        sealed.push(
            seal_packet(&engine.suite, rng, &mk(engine.suite.hmac(), &chain), &plain)
                .expect("seal"),
        );
        chain = crate::protocol::v1::chain::step(engine.suite.hmac(), &chain);
        packed = packed.get(n..).unwrap_or_default().to_vec();
        frag_i = frag_i.saturating_add(1);
        if finished {
            break;
        }
    }
    let parent = state.established_parent(cid).expect("parent");
    let (send_tag_key, _) =
        super::super::live::intro_tag_keys(state, parent, &signing).expect("tags");
    let now = state.ticked.expect("tick");
    let tag = super::super::live::bin_tag(
        engine.suite.hmac(),
        send_tag_key,
        ConversationSort::DirectMessage
            .persist_label()
            .expect("label"),
        crate::protocol::v1::payload::time_bin(now),
    );
    let channel = engine.defaults().persistents()[0].clone();
    (channel, tag, sealed)
}

pub(super) fn ingest_sealed_on_peer(
    engine: &mut Engine,
    rng: &CounterRng,
    peer: EngineState,
    body: &[u8],
) -> Result<EngineState, crate::protocol::v1::EngineError> {
    let poll = engine.poll(&peer).expect("poll");
    let mut last = Err(crate::protocol::v1::EngineError::UnknownTag);
    let mut locs: Vec<_> = poll
        .listen_durable
        .iter()
        .chain(poll.list.iter())
        .map(|l| (l.channel.clone(), l.tag))
        .collect();
    if locs.is_empty() {
        for channel in engine.defaults().persistents() {
            locs.push((
                channel.clone(),
                crate::protocol::v1::Tag::from_bytes([0; 32]),
            ));
        }
    }
    for (channel, tag) in locs {
        match engine.ingest_packet(peer.clone(), rng, channel, tag, body) {
            Ok(ok) => return Ok(ok.state),
            Err(e) => last = Err(e),
        }
    }
    last
}
