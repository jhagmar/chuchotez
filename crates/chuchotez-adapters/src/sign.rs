//! Identity signatures over `libcrux-ed25519` and `libcrux-ml-dsa`.

use chuchotez_domain::Policy;
use chuchotez_domain::Random32;
use chuchotez_domain::v1::{Sign, SignError, SignSeed, SigningKeyPair};
use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_dsa::{MLDSASignature, MLDSASigningKey, MLDSAVerificationKey};

/// libcrux identity signatures: Ed25519, ML-DSA-65, and both concatenated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LibcruxSign;

const SEED_32: usize = 32;
const CLASSIC_SIG: usize = 64;
const PQ_SIG: usize = 3309;
const PQ_SK: usize = 4032;
const PQ_PK: usize = 1952;

fn classic_from_seed(seed32: &[u8; SEED_32]) -> SigningKeyPair {
    let mut public = [0u8; SEED_32];
    libcrux_ed25519::secret_to_public(&mut public, seed32);
    SigningKeyPair::from_parts(public.to_vec(), seed32.to_vec())
}

fn pq_from_seed(seed32: [u8; SEED_32]) -> SigningKeyPair {
    let pair = ml_dsa_65::generate_key_pair(seed32);
    SigningKeyPair::from_parts(
        pair.verification_key.as_ref().to_vec(),
        pair.signing_key.as_ref().to_vec(),
    )
}

impl Sign for LibcruxSign {
    fn generate(&self, policy: Policy, seed: &SignSeed) -> Result<SigningKeyPair, SignError> {
        let bytes = seed.as_bytes();
        let mut first = [0u8; SEED_32];
        first.copy_from_slice(&bytes[..SEED_32]);
        match policy {
            Policy::Classic => Ok(classic_from_seed(&first)),
            Policy::PostQuantum => Ok(pq_from_seed(first)),
            Policy::Hybrid => {
                let mut second = [0u8; SEED_32];
                second.copy_from_slice(&bytes[SEED_32..]);
                let classic = classic_from_seed(&first);
                let pq = pq_from_seed(second);
                let mut public = classic.public_bytes().to_vec();
                public.extend_from_slice(pq.public_bytes());
                let mut secret = classic.secret_bytes().to_vec();
                secret.extend_from_slice(pq.secret_bytes());
                Ok(SigningKeyPair::from_parts(public, secret))
            }
        }
    }

    fn sign(
        &self,
        policy: Policy,
        sk: &[u8],
        message: &[u8],
        seed: &Random32,
    ) -> Result<Vec<u8>, SignError> {
        match policy {
            Policy::Classic => {
                let sk: &[u8; 32] = sk.try_into().map_err(|_| SignError::Sign)?;
                Ok(libcrux_ed25519::sign(message, sk)
                    .map_err(|_| SignError::Sign)?
                    .to_vec())
            }
            Policy::PostQuantum => {
                let arr: [u8; PQ_SK] = sk.try_into().map_err(|_| SignError::Sign)?;
                let key = MLDSASigningKey::new(arr);
                let sig = ml_dsa_65::sign(&key, message, b"", *seed.as_bytes())
                    .map_err(|_| SignError::Sign)?;
                Ok(sig.as_ref().to_vec())
            }
            Policy::Hybrid => {
                if sk.len() != 32 + PQ_SK {
                    return Err(SignError::Sign);
                }
                let mut classic = self.sign(Policy::Classic, &sk[..32], message, seed)?;
                let pq = self.sign(Policy::PostQuantum, &sk[32..], message, seed)?;
                classic.extend_from_slice(&pq);
                Ok(classic)
            }
        }
    }

    fn verify(
        &self,
        policy: Policy,
        pk: &[u8],
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), SignError> {
        match policy {
            Policy::Classic => {
                let pk: &[u8; 32] = pk.try_into().map_err(|_| SignError::Sign)?;
                let sig: &[u8; CLASSIC_SIG] = sig.try_into().map_err(|_| SignError::Sign)?;
                libcrux_ed25519::verify(message, pk, sig).map_err(|_| SignError::Sign)
            }
            Policy::PostQuantum => {
                let pk_arr: [u8; PQ_PK] = pk.try_into().map_err(|_| SignError::Sign)?;
                let sig_arr: [u8; PQ_SIG] = sig.try_into().map_err(|_| SignError::Sign)?;
                ml_dsa_65::verify(
                    &MLDSAVerificationKey::new(pk_arr),
                    message,
                    b"",
                    &MLDSASignature::new(sig_arr),
                )
                .map_err(|_| SignError::Sign)
            }
            Policy::Hybrid => {
                if pk.len() != 32 + PQ_PK || sig.len() != CLASSIC_SIG + PQ_SIG {
                    return Err(SignError::Sign);
                }
                self.verify(Policy::Classic, &pk[..32], message, &sig[..CLASSIC_SIG])?;
                self.verify(Policy::PostQuantum, &pk[32..], message, &sig[CLASSIC_SIG..])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LibcruxSign;
    use chuchotez_domain::Policy;
    use chuchotez_domain::Random32;
    use chuchotez_domain::v1::{SIGN_SEED_LEN, Sign, SignSeed, sign_pk_len};

    #[test]
    fn sign_verify_every_policy() {
        let port = LibcruxSign;
        let seed = SignSeed::from_bytes([5; SIGN_SEED_LEN]);
        let rng = Random32::from_bytes([7; 32]);
        for policy in [Policy::Classic, Policy::PostQuantum, Policy::Hybrid] {
            let keys = port.generate(policy, &seed).expect("gen");
            assert_eq!(keys.public_bytes().len(), sign_pk_len(policy));
            let sig = port
                .sign(policy, keys.secret_bytes(), b"msg", &rng)
                .expect("sign");
            port.verify(policy, keys.public_bytes(), b"msg", &sig)
                .expect("ok");
            assert!(
                port.verify(policy, keys.public_bytes(), b"no", &sig)
                    .is_err()
            );
        }
        assert_eq!(
            port.sign(Policy::Hybrid, &[], b"m", &rng).unwrap_err(),
            chuchotez_domain::v1::SignError::Sign
        );
        assert!(port.verify(Policy::Hybrid, &[], b"m", &[]).is_err());
        assert_eq!(port, LibcruxSign);
        assert_eq!(format!("{port:?}"), "LibcruxSign");
    }

    #[test]
    fn ed25519_matches_rfc_8032_test_1() {
        let port = LibcruxSign;
        let mut seed = [0u8; SIGN_SEED_LEN];
        seed[..32].copy_from_slice(&[
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ]);
        let keys = port
            .generate(Policy::Classic, &SignSeed::from_bytes(seed))
            .expect("gen");
        assert_eq!(
            keys.public_bytes(),
            &[
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a
            ]
        );
        let sig = port
            .sign(
                Policy::Classic,
                keys.secret_bytes(),
                b"",
                &Random32::from_bytes([0; 32]),
            )
            .expect("sign");
        assert_eq!(
            sig,
            [
                0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
                0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
                0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
                0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
                0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
            ]
        );
    }
}
