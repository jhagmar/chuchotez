use super::support::{established_pair, seal_dm_packet};
use crate::protocol::v1::payload::{DurableBody, Hlc, TxPayload, TxText};
use crate::protocol::v1::{ConversationId, EngineError, Tag};

fn text_body(cid: ConversationId, text: &str) -> DurableBody {
    DurableBody {
        conversation_id: cid,
        hlc: Hlc {
            wall_ms: 1_700_000_000_000,
            counter: 0,
        },
        payload: TxPayload::Text(TxText {
            body: text.into(),
            reply_to: None,
            expire_at: None,
        }),
    }
}

#[test]
fn ingest_refuses_a_packet_whose_tx_id_does_not_match_the_payload() {
    let mut pair = established_pair();
    let seed = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "seed", None)
        .expect("seed");
    pair.ada = seed.state;
    let seed_writes: Vec<_> = pair.engine.poll(&pair.ada).expect("sp").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &seed_writes);
    let cid = pair.ada_ids.conversation_id;
    let body = text_body(cid, "forged-id");
    let secret = pair.ada.established_secret(cid).expect("secret");
    let real = pair.engine.tx_id(&secret, &body.payload);
    let forged = Tag::from_bytes([0x5a; 32]);
    assert_ne!(real, forged);
    let (channel, tag, packets) =
        seal_dm_packet(&pair.engine, &pair.ada, &pair.rng, cid, forged, &body);
    let mut bob = pair.bob.clone();
    let mut ingested = Ok(bob.clone());
    for packet in packets {
        ingested = pair
            .engine
            .ingest_packet(bob, &pair.rng, channel.clone(), tag, &packet)
            .map(|ok| ok.state);
        if ingested.is_err() {
            break;
        }
        bob = ingested.clone().expect("state");
    }
    assert!(
        ingested.is_err(),
        "ingest refuses a packet whose tx_id does not match the payload MAC"
    );
    let state = ingested.unwrap_or(pair.bob);
    assert!(state.body(&forged).is_none());
    assert!(state.body(&real).is_none());
}

#[test]
fn established_ingest_refuses_a_body_for_another_conversation() {
    let mut pair = established_pair();
    let seed = pair
        .engine
        .send_text(pair.ada, &pair.rng, pair.ada_ids, "seed", None)
        .expect("seed");
    pair.ada = seed.state;
    let seed_writes: Vec<_> = pair.engine.poll(&pair.ada).expect("sp").write_durable;
    pair.ada = super::support::ack_all(&pair.engine, pair.ada);
    pair.bob = super::support::ingest_durable(&mut pair.engine, &pair.rng, pair.bob, &seed_writes);
    let cid = pair.ada_ids.conversation_id;
    let other = ConversationId::from_bytes([0x11; 32]);
    let body = text_body(other, "cross-row");
    let secret = pair.ada.established_secret(cid).expect("secret");
    let tx_id = pair.engine.tx_id(&secret, &body.payload);
    let (channel, tag, packets) =
        seal_dm_packet(&pair.engine, &pair.ada, &pair.rng, cid, tx_id, &body);
    let mut bob = pair.bob.clone();
    let mut ingested = Ok(bob.clone());
    for packet in packets {
        ingested = pair
            .engine
            .ingest_packet(bob, &pair.rng, channel.clone(), tag, &packet)
            .map(|ok| ok.state);
        if ingested.is_err() {
            break;
        }
        bob = ingested.clone().expect("state");
    }
    assert!(
        ingested.is_err(),
        "ingest refuses a body whose conversation_id is not the opening row"
    );
    let state = ingested.unwrap_or(pair.bob);
    assert!(state.body(&tx_id).is_none());
}

#[test]
fn handshake_rekey_refuses_an_occupied_conversation_id() {
    let mut pair = established_pair();
    let occupied = pair.ada_ids.conversation_id;
    let before = pair.ada.established_secret(occupied).expect("secret");
    let handshake = ConversationId::from_bytes([0x77; 32]);
    pair.ada.put_dm_invitee(
        pair.uid,
        pair.iid,
        handshake,
        super::super::party::InviteePhase::TicketReceived {
            ticket: pair
                .ada
                .ticket(occupied)
                .cloned()
                .unwrap_or(crate::protocol::v1::Ticket {
                    secret: before,
                    persistents: pair.engine.defaults().persistents().to_vec(),
                    expires: crate::protocol::v1::UnixSeconds::from_u64(1_800_000_000),
                }),
            list_from: crate::protocol::v1::TimeBin::from_u64(0),
        },
    );
    super::super::helpers::rekey_conversation(&mut pair.ada, handshake, occupied);
    assert_eq!(
        pair.ada.established_secret(occupied),
        Some(before),
        "rekey must refuse a conversation_id that already names another row"
    );
}
