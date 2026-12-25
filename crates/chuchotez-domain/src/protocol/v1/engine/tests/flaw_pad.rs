use crate::protocol::v1::chain::{join, mk, open_plain, seal_packet};
use crate::protocol::v1::fixtures::{
    CounterRng, DetJson, EchoArgon, EchoKem, EchoSign, HexB64, XorAead, XorHash, XorHmac,
};
use crate::protocol::v1::payload::{
    ConversationSort, PACKET_PAD_LEN, PacketPlain, PacketXorAck, pad, unpad,
};
use crate::protocol::v1::{Compress, CompressError, Secret, Suite, Tag};
use std::sync::Arc;

struct ZeroTailCompress;

impl Compress for ZeroTailCompress {
    fn compress(&self, src: &[u8]) -> Vec<u8> {
        let mut out = src.to_vec();
        out.push(0);
        out
    }

    fn decompress(&self, src: &[u8], max_uncompressed: usize) -> Result<Vec<u8>, CompressError> {
        if src.len() > max_uncompressed {
            return Err(CompressError::Oversize);
        }
        let Some((&0, body)) = src.split_last() else {
            return Err(CompressError::Codec);
        };
        Ok(body.to_vec())
    }
}

fn suite() -> Suite {
    Suite::new(
        Arc::new(XorHmac),
        Arc::new(ZeroTailCompress),
        Arc::new(HexB64),
        Arc::new(XorAead),
        Arc::new(DetJson),
        Arc::new(EchoKem),
        Arc::new(EchoSign),
        Arc::new(XorHash),
        Arc::new(EchoArgon),
    )
}

#[test]
fn pad_roundtrip_keeps_a_packed_body_that_ends_in_zero() {
    let packed = b"hello\0";
    let padded = pad(packed, PACKET_PAD_LEN).expect("pad");
    assert_eq!(unpad(&padded), packed.as_slice());
}

#[test]
fn packet_open_survives_compress_output_ending_in_zero() {
    let suite = suite();
    let rng = CounterRng::new();
    let secret = Secret::from_bytes([7; 32]);
    let chain = join(suite.hmac(), &secret, ConversationSort::HandshakeDm, &[]).expect("join");
    let key = mk(suite.hmac(), &chain);
    let plain = PacketPlain::XorAck(PacketXorAck {
        actor_id: Vec::new(),
        packet_seq: 0,
        set_xor: Tag::from_bytes([1; 32]),
    });
    let body = seal_packet(&suite, &rng, &key, &plain).expect("seal");
    let opened = open_plain(&suite, &key, &body).expect("open");
    assert_eq!(opened, plain);
}
