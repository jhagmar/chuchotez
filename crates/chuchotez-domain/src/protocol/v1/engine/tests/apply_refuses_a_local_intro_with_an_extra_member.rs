//! J inverse refuses extra LocalInviteeIntro members.

use super::support::unlock_tick;
use crate::protocol::v1::payload::PERSIST_MAX_UNCOMPRESSED;
use crate::protocol::v1::{
    AeadNonce, ConversationRef, DeviceId, Engine, EngineError, EngineState, Json, Policy,
};

fn open_persist(engine: &Engine, rec: &[u8]) -> Json {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("sealer"));
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce = AeadNonce::from_bytes(rec[32..44].try_into().expect("nonce"));
    let packed = engine
        .suite
        .aead()
        .open(&key, &nonce, b"", &rec[44..])
        .expect("open");
    let canonical = engine
        .suite
        .compress()
        .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
        .expect("z");
    engine.suite.canonical_json().decode(&canonical).expect("j")
}

fn seal_persist(engine: &Engine, rec: &[u8], json: &Json) -> Vec<u8> {
    let sealer = DeviceId::from_bytes(rec[..32].try_into().expect("sealer"));
    let key = engine
        .vault_key(b"chuchotez/1/persist", sealer)
        .expect("key");
    let nonce_bytes: [u8; 12] = rec[32..44].try_into().expect("nonce");
    let canonical = engine.suite.canonical_json().encode(json);
    let packed = engine.suite.compress().compress(&canonical);
    let ct = engine
        .suite
        .aead()
        .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
    let mut out = Vec::new();
    out.extend_from_slice(&rec[..44]);
    out.extend_from_slice(&ct);
    out
}

#[test]
fn apply_refuses_a_local_intro_with_an_extra_member() {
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
    let ie_named = engine
        .set_display_name(ie_id.state, &rng, ie_uid, ie_iid, "Bob")
        .expect("in");
    let (received, _) = engine
        .receive_ticket(ie_named.state, &rng, ie_uid, ie_iid, &ticket)
        .expect("recv");
    let ingested = engine
        .ingest_list(
            received.state,
            &rng,
            notice[0].channel.clone(),
            notice[0].tag,
            &notice.iter().map(|w| w.body.clone()).collect::<Vec<_>>(),
        )
        .expect("notice");
    let rec = ingested.persist().last().cloned().expect("intro");
    let json = open_persist(&engine, &rec);
    let Json::Object(mut members) = json else {
        panic!("local intro");
    };
    members.push(("extra".into(), Json::Bool(true)));
    let forged = seal_persist(&engine, &rec, &Json::Object(members));
    assert_eq!(
        engine.apply(ingested.state, &forged).unwrap_err(),
        EngineError::MalformedPersist,
        "J inverse refuses extra LocalInviteeIntro members"
    );
}
