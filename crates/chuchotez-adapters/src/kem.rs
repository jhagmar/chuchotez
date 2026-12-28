//! KEM generator and wrap over `libcrux-kem`.

use chuchotez_domain::Policy;
use chuchotez_domain::v1::{Kem, KemError, KemSeed, KeyPair};
use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey, key_gen_derand};

/// libcrux KEM: X25519, ML-KEM-768, and X-Wing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LibcruxKem;

const SEED_32: usize = 32;

fn alg(policy: Policy) -> Algorithm {
    match policy {
        Policy::Classic => Algorithm::X25519,
        Policy::PostQuantum => Algorithm::MlKem768,
        Policy::Hybrid => Algorithm::XWingKemDraft06,
    }
}

fn wrap_seed(policy: Policy, seed: &KemSeed) -> Vec<u8> {
    let bytes = seed.as_bytes();
    match policy {
        Policy::Classic => bytes[..SEED_32].to_vec(),
        Policy::PostQuantum => libcrux_sha2::sha256(bytes).to_vec(),
        Policy::Hybrid => {
            let mut out = bytes[..SEED_32].to_vec();
            out.extend_from_slice(&bytes[..SEED_32]);
            out
        }
    }
}

impl Kem for LibcruxKem {
    fn generate(&self, policy: Policy, seed: &KemSeed) -> Result<KeyPair, KemError> {
        let bytes = seed.as_bytes();
        let slice = match policy {
            Policy::Classic | Policy::Hybrid => &bytes[..SEED_32],
            Policy::PostQuantum => bytes.as_slice(),
        };
        let (sk, pk) = key_gen_derand(alg(policy), slice).map_err(|_| KemError::KeyGen)?;
        Ok(KeyPair::from_parts(pk.encode(), sk.encode()))
    }

    fn wrap(
        &self,
        policy: Policy,
        pk: &[u8],
        seed: &KemSeed,
    ) -> Result<(Vec<u8>, Vec<u8>), KemError> {
        let public = PublicKey::decode(alg(policy), pk).map_err(|_| KemError::Wrap)?;
        let (ss, ct) = public
            .encapsulate_derand(&wrap_seed(policy, seed))
            .map_err(|_| KemError::Wrap)?;
        Ok((ss.encode(), ct.encode()))
    }

    fn unwrap(&self, policy: Policy, sk: &[u8], kem_ct: &[u8]) -> Result<Vec<u8>, KemError> {
        let secret = PrivateKey::decode(alg(policy), sk).map_err(|_| KemError::Wrap)?;
        let ct = Ct::decode(alg(policy), kem_ct).map_err(|_| KemError::Wrap)?;
        Ok(ct
            .decapsulate(&secret)
            .map_err(|_| KemError::Wrap)?
            .encode())
    }
}

#[cfg(test)]
mod tests {
    use super::LibcruxKem;
    use chuchotez_domain::Policy;
    use chuchotez_domain::v1::{KEM_SEED_LEN, Kem, KemSeed, kem_ct_len, kem_pk_len};

    #[test]
    fn wrap_roundtrip_every_policy() {
        let port = LibcruxKem;
        let seed = KemSeed::from_bytes([3; KEM_SEED_LEN]);
        let wrap_seed = KemSeed::from_bytes([9; KEM_SEED_LEN]);
        for policy in [Policy::Classic, Policy::PostQuantum, Policy::Hybrid] {
            let keys = port.generate(policy, &seed).expect("gen");
            assert_eq!(keys.public_bytes().len(), kem_pk_len(policy));
            let (ss, ct) = port
                .wrap(policy, keys.public_bytes(), &wrap_seed)
                .expect("wrap");
            assert_eq!(ct.len(), kem_ct_len(policy));
            let opened = port
                .unwrap(policy, keys.secret_bytes(), &ct)
                .expect("unwrap");
            assert_eq!(opened, ss);
        }
        assert_eq!(port, LibcruxKem);
        assert_eq!(format!("{port:?}"), "LibcruxKem");
        assert!(port.wrap(Policy::Classic, &[], &seed).is_err());
    }

    #[test]
    fn x25519_matches_rfc_7748_alice_public_key() {
        let port = LibcruxKem;
        let mut seed = [0u8; KEM_SEED_LEN];
        seed[..32].copy_from_slice(&[
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ]);
        let keys = port
            .generate(Policy::Classic, &KemSeed::from_bytes(seed))
            .expect("gen");
        assert_eq!(
            keys.public_bytes(),
            &[
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
                0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
                0xaa, 0x9b, 0x4e, 0x6a
            ]
        );
    }

    #[test]
    fn unwrap_with_the_wrong_secret_still_returns_ok_for_mlkem_and_xwing() {
        let port = LibcruxKem;
        let seed_a = KemSeed::from_bytes([3; KEM_SEED_LEN]);
        let seed_b = KemSeed::from_bytes([4; KEM_SEED_LEN]);
        let wrap_seed = KemSeed::from_bytes([9; KEM_SEED_LEN]);
        for policy in [Policy::PostQuantum, Policy::Hybrid] {
            let a = port.generate(policy, &seed_a).expect("a");
            let b = port.generate(policy, &seed_b).expect("b");
            let (_ss, ct) = port
                .wrap(policy, a.public_bytes(), &wrap_seed)
                .expect("wrap");
            let opened = port
                .unwrap(policy, b.secret_bytes(), &ct)
                .expect("implicit rejection still returns a shared secret");
            assert_eq!(opened.len(), 32);
        }
    }

    #[test]
    fn wrap_seed_split_matches_the_protocol() {
        let port = LibcruxKem;
        let keys_seed = KemSeed::from_bytes([3; KEM_SEED_LEN]);
        let wrap_a = [9u8; KEM_SEED_LEN];
        let mut wrap_b = wrap_a;
        wrap_b[32] ^= 1;
        wrap_b[63] ^= 1;
        let pq = port.generate(Policy::PostQuantum, &keys_seed).expect("pq");
        let hybrid = port.generate(Policy::Hybrid, &keys_seed).expect("hy");
        let (_, pq_a) = port
            .wrap(
                Policy::PostQuantum,
                pq.public_bytes(),
                &KemSeed::from_bytes(wrap_a),
            )
            .expect("pq-a");
        let (_, pq_b) = port
            .wrap(
                Policy::PostQuantum,
                pq.public_bytes(),
                &KemSeed::from_bytes(wrap_b),
            )
            .expect("pq-b");
        let (_, hy_a) = port
            .wrap(
                Policy::Hybrid,
                hybrid.public_bytes(),
                &KemSeed::from_bytes([9; KEM_SEED_LEN]),
            )
            .expect("hy-a");
        let (_, hy_b) = port
            .wrap(
                Policy::Hybrid,
                hybrid.public_bytes(),
                &KemSeed::from_bytes(wrap_b),
            )
            .expect("hy-b");
        assert_eq!(hy_a, hy_b, "Hybrid wrap consumes the first 32 seed bytes");
        assert_ne!(pq_a, pq_b, "PostQuantum wrap consumes all 64 seed bytes");
    }

    #[test]
    fn post_quantum_wrap_uses_sha256_of_the_seed() {
        let port = LibcruxKem;
        let keys = port
            .generate(Policy::PostQuantum, &KemSeed::from_bytes([3; KEM_SEED_LEN]))
            .expect("pq");
        let seed = KemSeed::from_bytes([9; KEM_SEED_LEN]);
        let (_, ct) = port
            .wrap(Policy::PostQuantum, keys.public_bytes(), &seed)
            .expect("wrap");
        let public =
            libcrux_kem::PublicKey::decode(libcrux_kem::Algorithm::MlKem768, keys.public_bytes())
                .expect("pk");
        let (_, expected) = public
            .encapsulate_derand(&libcrux_sha2::sha256(seed.as_bytes()))
            .expect("enc");
        assert_eq!(ct, expected.encode());
    }
}
