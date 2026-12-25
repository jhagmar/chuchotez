use super::super::{Engine, EngineState};
use crate::protocol::v1::UnlockSecret;
use crate::protocol::v1::fixtures::CounterRng;

#[test]
fn host_cycle_acks_a_post_and_a_blob() {
    use crate::protocol::v1::fixtures::{sample_durable, test_engine};
    use crate::protocol::v1::{Address, Defaults, Kind, NotificationPrivacy, Policy, Tag};
    let defaults = Defaults::try_new(
        vec![sample_durable()],
        Vec::new(),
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
    let ticked = engine.tick(wrapped.state, 1_700_000_000).expect("tick");
    assert!(
        engine
            .poll(&ticked.state)
            .expect("empty")
            .write_durable
            .is_empty()
    );
    let (user_ok, uid) = engine.create_user(ticked.state, &rng).expect("user");
    let (id_ok, iid) = engine
        .create_identity(user_ok.state, &rng, uid, Policy::Classic)
        .expect("id");
    let named = engine
        .set_display_name(id_ok.state, &rng, uid, iid, "Ada")
        .expect("name");
    let (invited, cid) = engine
        .create_invite(named.state, &rng, uid, iid, 1_800_000_000, None)
        .expect("inv");
    let polled = engine.poll(&invited.state).expect("poll");
    assert!(!polled.write_durable.is_empty());
    assert!(!polled.list.is_empty());
    let mut state = invited.state;
    for write in polled.write_durable {
        state = engine
            .write_ack(state, write.channel, write.tag, &write.body)
            .expect("ack")
            .state;
    }
    assert!(engine.poll(&state).expect("acked").write_durable.is_empty());
    let kind = Kind::try_from("blossom").expect("k");
    let address = Address::try_from("https://blob.example").expect("a");
    let tag = Tag::from_bytes([7; 32]);
    state.blob_puts.push(super::super::BlobPut {
        kind: kind.clone(),
        address: address.clone(),
        tag,
        body: b"cipher".to_vec(),
    });
    let blobs = engine.poll(&state).expect("blobs");
    assert_eq!(blobs.blob_put.len(), 1);
    state = engine
        .write_blob_ack(state, kind, address, tag, b"cipher")
        .expect("blob-ack")
        .state;
    assert!(engine.poll(&state).expect("clear").blob_put.is_empty());
    let _ = cid;
}
