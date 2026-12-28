//! Empty group list of W-1 completes that bin.

use super::support::group_live_pair;
use crate::protocol::v1::EngineError;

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
