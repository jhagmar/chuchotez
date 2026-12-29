//! Vault wrap, persist records, and mutation.

use super::super::chain::{join, mk, next_fragment, packed_tx, seal_packet, step};
use super::super::codec::{durable_body_to_json, vault_header_to_json};
use super::super::hmac::{HmacSha256Key, expand};
use super::super::kem::KemSeed;
use super::super::payload::{
    ConversationSort, DurableBody, PERSIST_MAX_UNCOMPRESSED, TxPayload, UnlockSecret, VAULT_M,
    VAULT_P, VAULT_T, VaultHeader, time_bin,
};
use super::super::sign::SignSeed;
use super::super::{
    AEAD_NONCE_LEN, Actor, AeadKey, AeadNonce, ConversationId, EngineError, Json, PersistSeq,
    Policy, Secret, Tag, UnixSeconds,
};
use super::query::*;
use super::state::DeviceKeys;
use super::{Engine, EngineState, PERSIST_TAG};
use crate::protocol::Rng;

pub(super) fn local_handshake_send_tag_key(
    state: &EngineState,
    cid: ConversationId,
) -> Option<super::super::TagKey> {
    if state.is_sync(cid) {
        let id = state.device.keys.as_ref()?.id;
        if let Some(log) = state.device.conversations.get(&cid) {
            let _ = log;
        }
        if let Some(intro) = super::helpers::inviter_intro_for(state, cid)
            && state.bodies().iter().any(|tx| {
                matches!(
                    &tx.payload,
                    TxPayload::SyncInviterIntro(row) if row.device_id == id
                ) && tx.conversation_id == cid
            })
        {
            return Some(intro.send_tag_key);
        }
        if let Some(intro) = super::helpers::invitee_intro_for(state, cid)
            && state.bodies().iter().any(|tx| {
                matches!(
                    &tx.payload,
                    TxPayload::SyncInviteeIntro(row) if row.device_id == id
                ) && tx.conversation_id == cid
            })
        {
            return Some(intro.send_tag_key);
        }
        return None;
    }
    let (user, identity) = state.owner(cid)?;
    let signing = state.bodies().iter().find_map(|tx| match &tx.payload {
        TxPayload::EngineCreateIdentity {
            user_id,
            identity_id,
            signing,
            ..
        } if user_id == &user && identity_id == &identity => Some(signing.public_bytes().to_vec()),
        _ => None,
    })?;
    super::live::intro_tag_keys(state, cid, &signing).map(|(send, _)| send)
}

impl Engine {
    /// Wrap the held DEK, minting one from `rng` when absent.
    pub fn wrap_dek(
        &mut self,
        mut state: EngineState,
        rng: &dyn Rng,
        policy: Policy,
        secret: &UnlockSecret,
    ) -> Result<WrapDekOk, EngineError> {
        if let UnlockSecret::Passphrase(pass) = secret
            && (pass.len() < super::super::limits::PASSPHRASE_MIN_LEN
                || pass.len() > super::super::limits::PASSPHRASE_MAX_LEN
                || !super::super::unicode::is_nfc(pass))
        {
            return Err(EngineError::UnlockFailed);
        }
        if self.dek.is_none() {
            self.dek = Some(AeadKey::from_bytes(rng.random32().into_bytes()));
            self.header = None;
        }
        let keys_match = state.device.keys.as_ref().is_some_and(|keys| {
            keys.enc.public_bytes().len() == super::super::kem_pk_len(policy)
                && keys.sign.public_bytes().len() == super::super::sign::sign_pk_len(policy)
        });
        if !keys_match {
            let id = state
                .device
                .keys
                .as_ref()
                .map(|keys| keys.id)
                .unwrap_or_else(|| super::super::DeviceId::from(rng.random32()));
            state.device.keys = Some(DeviceKeys {
                id,
                enc: self
                    .suite
                    .kem()
                    .generate(policy, &KemSeed::from_pair(rng.random32(), rng.random32()))
                    .map_err(|_| EngineError::MalformedPayload)?,
                sign: self
                    .suite
                    .sign()
                    .generate(policy, &SignSeed::from_pair(rng.random32(), rng.random32()))
                    .map_err(|_| EngineError::MalformedPayload)?,
            });
        }
        let dek = self.dek.as_ref().expect("dek");
        let fresh_salt = || {
            rng.random32().into_bytes()[..super::super::limits::VAULT_SALT_LEN]
                .try_into()
                .expect("16")
        };
        let mut header = if let Some(existing) = self.header.clone() {
            existing
        } else {
            VaultHeader {
                salt: fresh_salt(),
                m: VAULT_M,
                t: VAULT_T,
                p: VAULT_P,
                passphrase_nonce: None,
                passphrase_wrapped_dek: None,
                prf_nonce: None,
                prf_wrapped_dek: None,
            }
        };
        match secret {
            UnlockSecret::Passphrase(pass) => {
                header.salt = fresh_salt();
                let kek = self
                    .suite
                    .argon()
                    .hash(pass.as_bytes(), &header.salt, VAULT_M, VAULT_T, VAULT_P)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let nonce_bytes: [u8; 12] =
                    rng.random32().into_bytes()[..12].try_into().expect("12");
                let nonce = AeadNonce::from_bytes(nonce_bytes);
                let ct =
                    self.suite
                        .aead()
                        .seal(&AeadKey::from_bytes(kek), &nonce, b"", dek.as_bytes());
                header.passphrase_nonce = Some(nonce_bytes);
                header.passphrase_wrapped_dek = Some(ct);
            }
            UnlockSecret::Prf(prf) => {
                if header.passphrase_wrapped_dek.is_none() {
                    header.salt = fresh_salt();
                }
                let nonce_bytes: [u8; 12] =
                    rng.random32().into_bytes()[..12].try_into().expect("12");
                let nonce = AeadNonce::from_bytes(nonce_bytes);
                let ct =
                    self.suite
                        .aead()
                        .seal(&AeadKey::from_bytes(*prf), &nonce, b"", dek.as_bytes());
                header.prf_nonce = Some(nonce_bytes);
                header.prf_wrapped_dek = Some(ct);
            }
        }
        let json = vault_header_to_json(self.suite.b64u(), &header);
        let packed = self
            .suite
            .compress()
            .compress(&self.suite.canonical_json().encode(&json));
        self.header = Some(header);
        Ok(WrapDekOk {
            header: packed,
            state,
        })
    }

    /// Derive the KEK and hold the DEK.
    pub fn unlock(&mut self, header: &[u8], secret: &UnlockSecret) -> Result<(), EngineError> {
        let raw = self
            .suite
            .compress()
            .decompress(header, super::super::payload::VAULT_MAX_UNCOMPRESSED)
            .map_err(|_| EngineError::UnlockFailed)?;
        let json = self
            .suite
            .canonical_json()
            .decode(&raw)
            .map_err(|_| EngineError::UnlockFailed)?;
        let Json::Object(members) = json else {
            return Err(EngineError::UnlockFailed);
        };
        const HEADER_KEYS: &[&str] = &[
            "type",
            "salt",
            "m",
            "t",
            "p",
            "passphrase_nonce",
            "passphrase_wrapped_dek",
            "prf_nonce",
            "prf_wrapped_dek",
        ];
        if members
            .iter()
            .any(|(k, _)| !HEADER_KEYS.contains(&k.as_str()))
            || HEADER_KEYS
                .iter()
                .any(|key| !members.iter().any(|(k, _)| k == key))
        {
            return Err(EngineError::UnlockFailed);
        }
        let get = |k: &str| members.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        match get("type") {
            Some(Json::String(s)) if s == "v1-vault-header" => {}
            _ => return Err(EngineError::UnlockFailed),
        }
        match (get("m"), get("t"), get("p")) {
            (Some(Json::Number(m)), Some(Json::Number(t)), Some(Json::Number(p)))
                if *m == u64::from(VAULT_M)
                    && *t == u64::from(VAULT_T)
                    && *p == u64::from(VAULT_P) => {}
            _ => return Err(EngineError::UnlockFailed),
        }
        let salt_s = match get("salt") {
            Some(Json::String(s)) => s,
            _ => return Err(EngineError::UnlockFailed),
        };
        let salt_v = self
            .suite
            .b64u()
            .decode(salt_s)
            .map_err(|_| EngineError::UnlockFailed)?;
        let salt: [u8; 16] = salt_v.try_into().map_err(|_| EngineError::UnlockFailed)?;
        match secret {
            UnlockSecret::Passphrase(pass) => {
                if pass.len() < super::super::limits::PASSPHRASE_MIN_LEN
                    || pass.len() > super::super::limits::PASSPHRASE_MAX_LEN
                    || !super::super::unicode::is_nfc(pass)
                {
                    return Err(EngineError::UnlockFailed);
                }
                let kek = self
                    .suite
                    .argon()
                    .hash(pass.as_bytes(), &salt, VAULT_M, VAULT_T, VAULT_P)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let nonce_s = match get("passphrase_nonce") {
                    Some(Json::String(s)) => s,
                    _ => return Err(EngineError::UnlockFailed),
                };
                let nonce_v = self
                    .suite
                    .b64u()
                    .decode(nonce_s)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let nonce_arr: [u8; 12] =
                    nonce_v.try_into().map_err(|_| EngineError::UnlockFailed)?;
                let ct_s = match get("passphrase_wrapped_dek") {
                    Some(Json::String(s)) => s,
                    _ => return Err(EngineError::UnlockFailed),
                };
                let ct = self
                    .suite
                    .b64u()
                    .decode(ct_s)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let dek = self
                    .suite
                    .aead()
                    .open(
                        &AeadKey::from_bytes(kek),
                        &AeadNonce::from_bytes(nonce_arr),
                        b"",
                        &ct,
                    )
                    .map_err(|_| EngineError::UnlockFailed)?;
                let dek_arr: [u8; 32] = dek.try_into().map_err(|_| EngineError::UnlockFailed)?;
                self.dek = Some(AeadKey::from_bytes(dek_arr));
            }
            UnlockSecret::Prf(prf) => {
                let nonce_s = match get("prf_nonce") {
                    Some(Json::String(s)) => s,
                    _ => return Err(EngineError::UnlockFailed),
                };
                let nonce_v = self
                    .suite
                    .b64u()
                    .decode(nonce_s)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let nonce_arr: [u8; 12] =
                    nonce_v.try_into().map_err(|_| EngineError::UnlockFailed)?;
                let ct_s = match get("prf_wrapped_dek") {
                    Some(Json::String(s)) => s,
                    _ => return Err(EngineError::UnlockFailed),
                };
                let ct = self
                    .suite
                    .b64u()
                    .decode(ct_s)
                    .map_err(|_| EngineError::UnlockFailed)?;
                let dek = self
                    .suite
                    .aead()
                    .open(
                        &AeadKey::from_bytes(*prf),
                        &AeadNonce::from_bytes(nonce_arr),
                        b"",
                        &ct,
                    )
                    .map_err(|_| EngineError::UnlockFailed)?;
                let dek_arr: [u8; 32] = dek.try_into().map_err(|_| EngineError::UnlockFailed)?;
                self.dek = Some(AeadKey::from_bytes(dek_arr));
            }
        }
        self.header = Some(self.vault_header_from_members(&members, salt)?);
        Ok(())
    }

    fn vault_header_from_members(
        &self,
        members: &[(String, Json)],
        salt: [u8; 16],
    ) -> Result<VaultHeader, EngineError> {
        let get = |k: &str| members.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let u32_or = |k: &str, fallback: u32| match get(k) {
            Some(Json::Number(n)) => u32::try_from(*n).unwrap_or(fallback),
            None | Some(_) => fallback,
        };
        Ok(VaultHeader {
            salt,
            m: u32_or("m", VAULT_M),
            t: u32_or("t", VAULT_T),
            p: u32_or("p", VAULT_P),
            passphrase_nonce: self.opt_nonce12(get("passphrase_nonce"))?,
            passphrase_wrapped_dek: self.opt_bytes(get("passphrase_wrapped_dek"))?,
            prf_nonce: self.opt_nonce12(get("prf_nonce"))?,
            prf_wrapped_dek: self.opt_bytes(get("prf_wrapped_dek"))?,
        })
    }

    fn opt_nonce12(&self, value: Option<&Json>) -> Result<Option<[u8; 12]>, EngineError> {
        match value {
            None | Some(Json::Null) => Ok(None),
            Some(Json::String(s)) => {
                let bytes = self
                    .suite
                    .b64u()
                    .decode(s)
                    .map_err(|_| EngineError::UnlockFailed)?;
                Ok(Some(
                    bytes.try_into().map_err(|_| EngineError::UnlockFailed)?,
                ))
            }
            _ => Err(EngineError::UnlockFailed),
        }
    }

    fn opt_bytes(&self, value: Option<&Json>) -> Result<Option<Vec<u8>>, EngineError> {
        match value {
            None | Some(Json::Null) => Ok(None),
            Some(Json::String(s)) => self
                .suite
                .b64u()
                .decode(s)
                .map(Some)
                .map_err(|_| EngineError::UnlockFailed),
            _ => Err(EngineError::UnlockFailed),
        }
    }

    /// Drop the held DEK and zero its bytes.
    pub fn lock(&mut self) {
        if let Some(dek) = self.dek.as_mut() {
            dek.zeroize();
        }
        self.dek = None;
        self.header = None;
    }

    pub(super) fn require_dek(&self) -> Result<&AeadKey, EngineError> {
        self.dek.as_ref().ok_or(EngineError::Locked)
    }

    pub(super) fn require_tick(state: &EngineState) -> Result<UnixSeconds, EngineError> {
        state.ticked.ok_or(EngineError::NotTicked)
    }

    pub(super) fn engine_secret(&self) -> Result<Secret, EngineError> {
        let dek = self.require_dek()?;
        Ok(Secret::from_bytes(
            expand(
                self.suite.hmac(),
                &HmacSha256Key::from_bytes(*dek.as_bytes()),
                super::super::limits::ENGINE_INFO,
            )
            .into_bytes(),
        ))
    }

    pub(super) fn engine_conversation_id(&self) -> Result<ConversationId, EngineError> {
        let secret = self.engine_secret()?;
        Ok(ConversationId::from_bytes(
            expand(
                self.suite.hmac(),
                &HmacSha256Key::from_bytes(*secret.as_bytes()),
                super::super::limits::ENGINE_ID_INFO,
            )
            .into_bytes(),
        ))
    }

    pub(super) fn tx_id(&self, conv_secret: &Secret, payload: &TxPayload) -> Tag {
        let key = expand(
            self.suite.hmac(),
            &HmacSha256Key::from_bytes(*conv_secret.as_bytes()),
            super::super::limits::TX_ID_INFO,
        );
        let json = super::super::codec::payload_to_json(self.suite.b64u(), payload);
        let canonical = self.suite.canonical_json().encode(&json);
        Tag::from_bytes(
            self.suite
                .hmac()
                .mac(&HmacSha256Key::from_bytes(key.into_bytes()), &canonical)
                .into_bytes(),
        )
    }

    pub(super) fn sealer_id(state: &EngineState) -> Result<super::super::DeviceId, EngineError> {
        state
            .device
            .keys
            .as_ref()
            .map(|keys| keys.id)
            .ok_or(EngineError::MalformedPersist)
    }

    pub(super) fn vault_key(
        &self,
        label: &[u8],
        sealer: super::super::DeviceId,
    ) -> Result<AeadKey, EngineError> {
        let dek = self.require_dek()?;
        let mut info = Vec::with_capacity(label.len() + 32);
        info.extend_from_slice(label);
        info.extend_from_slice(sealer.as_bytes());
        Ok(AeadKey::from_bytes(
            expand(
                self.suite.hmac(),
                &HmacSha256Key::from_bytes(*dek.as_bytes()),
                &info,
            )
            .into_bytes(),
        ))
    }

    pub(super) fn persist_record(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        body: &DurableBody,
    ) -> Result<Vec<u8>, EngineError> {
        self.persist_record_from(state, seq, body, &self.persist_actor(state, body))
    }

    pub(super) fn persist_record_from(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        body: &DurableBody,
        actor: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        #[rustfmt::skip]
        let Json::Object(mut members) = durable_body_to_json(self.suite.b64u(), body) else { return Err(EngineError::MalformedPersist); };
        members.push((
            "actor".into(),
            super::super::codec::bstr(self.suite.b64u(), actor),
        ));
        if let Some(tx_id) = self.persist_tx_id(state, body) {
            members.push((
                "tx_id".into(),
                super::super::codec::bstr(self.suite.b64u(), tx_id.as_bytes()),
            ));
        }
        self.seal_persist_json(state, seq, &Json::Object(members))
    }

    pub(super) fn persist_durable(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        body: &DurableBody,
    ) -> Result<Vec<u8>, EngineError> {
        #[rustfmt::skip]
        let Json::Object(mut members) = durable_body_to_json(self.suite.b64u(), body) else { return Err(EngineError::MalformedPersist); };
        if let Some(tx_id) = self.persist_tx_id(state, body) {
            members.push((
                "tx_id".into(),
                super::super::codec::bstr(self.suite.b64u(), tx_id.as_bytes()),
            ));
        }
        self.seal_persist_json(state, seq, &Json::Object(members))
    }

    fn persist_tx_id(&self, state: &EngineState, body: &DurableBody) -> Option<Tag> {
        let secret = if super::helpers::is_engine_payload(&body.payload) {
            self.engine_secret().ok()?
        } else if let Ok(secret) = self.conv_secret(state, &body.conversation_id) {
            secret
        } else {
            state.ticket(body.conversation_id)?.secret
        };
        Some(self.tx_id(&secret, &body.payload))
    }

    fn persist_actor(&self, state: &EngineState, body: &DurableBody) -> Vec<u8> {
        match state.sort_of(body.conversation_id) {
            Some(
                ConversationSort::DirectMessage
                | ConversationSort::Group
                | ConversationSort::Synchronization,
            ) => super::live::local_material(self, state, body.conversation_id)
                .map(|(actor, _)| actor.as_bytes().to_vec())
                .unwrap_or_default(),
            Some(ConversationSort::HandshakeDm | ConversationSort::HandshakeSync) => Vec::new(),
            _ => Vec::new(),
        }
    }

    pub(super) fn persist_local_invitee_intro(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        body: &DurableBody,
        intake: &crate::protocol::v1::KeyPair,
        shared_inviter: &Secret,
    ) -> Result<Vec<u8>, EngineError> {
        let json = Json::Object(vec![
            (
                "type".into(),
                Json::String("v1-persist-local-invitee-intro".into()),
            ),
            ("body".into(), durable_body_to_json(self.suite.b64u(), body)),
            (
                "intake".into(),
                super::helpers::keypair_json(
                    self.suite.b64u(),
                    intake.public_bytes(),
                    intake.secret_bytes(),
                ),
            ),
            (
                "shared_inviter".into(),
                super::super::codec::bstr(self.suite.b64u(), shared_inviter.as_bytes()),
            ),
        ]);
        self.seal_persist_json(state, seq, &json)
    }

    pub(super) fn persist_local_inviter_intro(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        body: &DurableBody,
        shared_inviter: &Secret,
        shared_invitee: &Secret,
    ) -> Result<Vec<u8>, EngineError> {
        let json = Json::Object(vec![
            (
                "type".into(),
                Json::String("v1-persist-local-inviter-intro".into()),
            ),
            ("body".into(), durable_body_to_json(self.suite.b64u(), body)),
            (
                "shared_inviter".into(),
                super::super::codec::bstr(self.suite.b64u(), shared_inviter.as_bytes()),
            ),
            (
                "shared_invitee".into(),
                super::super::codec::bstr(self.suite.b64u(), shared_invitee.as_bytes()),
            ),
        ]);
        self.seal_persist_json(state, seq, &json)
    }

    fn seal_persist_json(
        &self,
        state: &EngineState,
        seq: PersistSeq,
        json: &Json,
    ) -> Result<Vec<u8>, EngineError> {
        let sealer = Self::sealer_id(state)?;
        let key = self.vault_key(super::super::limits::PERSIST_INFO, sealer)?;
        if seq.as_u64() == u64::MAX {
            return Err(EngineError::MalformedPersist);
        }
        let canonical = self.suite.canonical_json().encode(json);
        (canonical.len() <= PERSIST_MAX_UNCOMPRESSED)
            .then_some(())
            .ok_or(EngineError::BodyTooLarge)?;
        let packed = self.suite.compress().compress(&canonical);
        let _ = self.suite.hash().hash(&packed);
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&PERSIST_TAG);
        nonce_bytes[4..].copy_from_slice(&seq.as_u64().to_be_bytes());
        let nonce = AeadNonce::from_bytes(nonce_bytes);
        let ct = self.suite.aead().seal(&key, &nonce, b"", &packed);
        let mut out = Vec::with_capacity(32 + AEAD_NONCE_LEN + ct.len());
        out.extend_from_slice(sealer.as_bytes());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub(super) fn post_handshake_packets(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        conversation_id: ConversationId,
        conv_secret: &Secret,
        tx_id: Tag,
    ) -> Result<(), EngineError> {
        let now = Self::require_tick(state)?;
        let cid = conversation_id;
        let (sort, persistents) = if let Some(t) = state.ticket(cid) {
            let sort = if state.is_sync(cid) {
                ConversationSort::HandshakeSync
            } else {
                ConversationSort::HandshakeDm
            };
            (sort, t.persistents.clone())
        } else {
            return Err(EngineError::UnknownIds);
        };
        let intro_tx = state.body(&tx_id).is_some_and(|body| {
            matches!(
                body.payload,
                TxPayload::InviteeIntro(_)
                    | TxPayload::InviterIntro(_)
                    | TxPayload::SyncInviteeIntro(_)
                    | TxPayload::SyncInviterIntro(_)
                    | TxPayload::Notice(_)
            )
        });
        let both_intros = super::helpers::inviter_intro_for(state, cid).is_some()
            && super::helpers::invitee_intro_for(state, cid).is_some();
        let tag = if !intro_tx
            && both_intros
            && let Some(send_tag_key) = local_handshake_send_tag_key(state, cid)
        {
            super::live::bin_tag(
                self.suite.hmac(),
                send_tag_key,
                sort.persist_label().expect("handshake persist"),
                time_bin(now),
            )
        } else {
            Tag::from_bytes(
                expand(
                    self.suite.hmac(),
                    &HmacSha256Key::from_bytes(*conv_secret.as_bytes()),
                    &[
                        super::super::limits::HANDSHAKE_INVITE_INFO,
                        &time_bin(now).as_u64().to_be_bytes(),
                    ]
                    .concat(),
                )
                .into_bytes(),
            )
        };
        let actor = Actor::handshake();
        self.absorb_peer_wraps(state, cid);
        self.write_chain_packets(state, rng, cid, sort, &persistents, tag, tx_id, actor, true)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_chain_packets(
        &self,
        state: &mut EngineState,
        rng: &dyn Rng,
        conversation_id: ConversationId,
        sort: super::super::payload::ConversationSort,
        persistents: &[super::super::DurableChannel],
        tag: Tag,
        tx_id: Tag,
        actor: Actor,
        count_since: bool,
    ) -> Result<(), EngineError> {
        let secret = self.conv_secret(state, &conversation_id)?;
        let now = state.ticked;
        if let Some(chains) = state.chains_mut(conversation_id)
            && chains.heal.on_ephemeral
        {
            let due = now.is_some_and(|now| {
                chains
                    .heal
                    .sent_at
                    .is_some_and(|sent| now >= sent.saturating_add(3))
            });
            chains.heal.ready.clear();
            chains.heal.sealed_from = None;
            chains.heal.sealed_to = None;
            if due {
                chains.heal.needs_reseal = true;
            }
        }
        let body = state.body(&tx_id).ok_or(EngineError::UnknownIds)?.clone();
        let mut packed = packed_tx(&self.suite, &body);
        let set_xor = super::helpers::set_xor_on(state, conversation_id);
        let mut chain = match state
            .chains(conversation_id)
            .and_then(|c| c.send.get(&actor))
        {
            Some(c) => c.clone(),
            None => join(self.suite.hmac(), &secret, sort, actor.as_bytes())?,
        };
        let mut frag_i = 0u64;
        if state.established(conversation_id).is_some()
            && let Some(mixed) = self.mixed_chain(state, conversation_id, sort, &chain, true)
        {
            let epoch = chain.epoch.as_u64();
            chain = mixed;
            self.drop_mixed_shared(state, conversation_id, true, epoch);
        }
        loop {
            let (packet, n) = next_fragment(
                &self.suite,
                &packed,
                tx_id,
                set_xor,
                chain.packet_seq.as_u64(),
                frag_i,
                actor.as_bytes(),
            )?;
            let mk_bytes = mk(self.suite.hmac(), &chain);
            let sealed = seal_packet(&self.suite, rng, &mk_bytes, &packet)?;
            for ch in persistents {
                let write = DurableWrite {
                    channel: ch.clone(),
                    tag,
                    body: sealed.clone(),
                };
                if matches!(
                    sort,
                    ConversationSort::HandshakeDm | ConversationSort::HandshakeSync
                ) && !state.handshake_holds.iter().any(|hold| {
                    hold.conversation_id == conversation_id
                        && hold.write.channel == write.channel
                        && hold.write.body == write.body
                }) {
                    state.handshake_holds.push(super::state::HandshakeHold {
                        conversation_id,
                        write: write.clone(),
                    });
                }
                state.writes.push(write);
            }
            chain = step(self.suite.hmac(), &chain);
            if count_since {
                self.note_sent_packet(state, conversation_id);
            }
            let finished = matches!(packet, super::super::payload::PacketPlain::TxFragLast(_));
            packed = packed.get(n..).unwrap_or_default().to_vec();
            frag_i = frag_i.saturating_add(1);
            if finished {
                break;
            }
        }
        if let Some(chains) = state.chains_mut(conversation_id) {
            chains.send.insert(actor, chain);
        }
        Ok(())
    }

    pub(super) fn merge_tx(
        &self,
        state: &mut EngineState,
        conv_secret: &Secret,
        conversation_id: ConversationId,
        payload: TxPayload,
    ) -> Result<(Tag, DurableBody, Vec<u8>), EngineError> {
        let now = Self::require_tick(state)?;
        let tx_id = self.tx_id(conv_secret, &payload);
        let body = DurableBody {
            conversation_id,
            hlc: state.mint_hlc(now),
            payload,
        };
        if let Some(existing) = state.body(&tx_id) {
            if existing.payload == body.payload {
                let persist = self.persist_record(state, state.next_seq, &existing)?;
                let seq = state.next_seq;
                state.persist_log.insert(seq, tx_id);
                state.next_seq = state.next_seq.saturating_add(1);
                return Ok((tx_id, existing.clone(), persist));
            }
            return Err(EngineError::Equivocation);
        }
        let persist = self.persist_record(state, state.next_seq, &body)?;
        let seq = state.next_seq;
        state.persist_log.insert(seq, tx_id);
        state.next_seq = state.next_seq.saturating_add(1);
        state.insert_body(tx_id, body.clone())?;
        Ok((tx_id, body, persist))
    }

    #[rustfmt::skip]
    pub(super) fn mutate(
        &self,
        state: EngineState,
        rng: Option<&dyn crate::protocol::Rng>,
        conv_secret: &Secret,
        payloads: Vec<TxPayload>,
    ) -> Result<MutateOk, EngineError> {
        let conversation_id = self.engine_conversation_id()?;
        let mut state = state;
        if let Some(rng) = rng
            && state.device.keys.is_none()
        {
            self.ensure_device_keys(&mut state, rng, Policy::Classic)?;
        }
        let mut ok = self.mutate_on(state, conv_secret, conversation_id, payloads.clone())?;
        if let Some(rng) = rng { self.fan_engine_to_sync(&mut ok.state, rng, &payloads)?; }
        Ok(ok)
    }

    pub(super) fn mutate_on(
        &self,
        mut state: EngineState,
        conv_secret: &Secret,
        conversation_id: ConversationId,
        payloads: Vec<TxPayload>,
    ) -> Result<MutateOk, EngineError> {
        let mut persist = Vec::new();
        for payload in payloads {
            let (_, _, rec) = self.merge_tx(&mut state, conv_secret, conversation_id, payload)?;
            persist.push(rec);
        }
        Ok(MutateOk {
            state,
            persist,
            pings: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::local_handshake_send_tag_key;
    use crate::protocol::v1::fixtures::{CounterRng, test_engine};
    use crate::protocol::v1::payload::TxPayload;
    use crate::protocol::v1::{EngineState, Json, Policy, UnlockSecret};

    #[test]
    fn vault_header_helpers_refuse_wrong_json_types() {
        let mut engine = test_engine();
        let rng = CounterRng::new();
        let wrapped = engine
            .wrap_dek(
                EngineState::new(),
                &rng,
                Policy::Classic,
                &UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("wrap");
        engine.lock();
        engine
            .unlock(
                &wrapped.header,
                &UnlockSecret::Passphrase("passpass".into()),
            )
            .expect("unlock");
        let header = engine.header.clone().expect("header");
        let parsed = engine
            .vault_header_from_members(&[("m".into(), Json::Bool(true))], header.salt)
            .expect("fallback m");
        assert_eq!(parsed.m, crate::protocol::v1::payload::VAULT_M);
        assert_eq!(
            engine
                .vault_header_from_members(
                    &[("passphrase_nonce".into(), Json::Bool(true))],
                    header.salt
                )
                .unwrap_err(),
            crate::protocol::v1::EngineError::UnlockFailed
        );
        assert_eq!(
            engine
                .vault_header_from_members(
                    &[("passphrase_wrapped_dek".into(), Json::Number(1))],
                    header.salt
                )
                .unwrap_err(),
            crate::protocol::v1::EngineError::UnlockFailed
        );
        let _ = local_handshake_send_tag_key(
            &EngineState::new(),
            crate::protocol::v1::ConversationId::from_bytes([0; 32]),
        );
        let mut engine = test_engine();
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
        let mut state = invited.state;
        state.retain_bodies(|_, body| {
            !matches!(body.payload, TxPayload::EngineCreateIdentity { .. })
        });
        assert!(
            local_handshake_send_tag_key(&state, cid).is_none(),
            "handshake send tag needs the owning identity create tx"
        );
    }
}
