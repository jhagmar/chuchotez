//! Fold and apply persist records.

use super::super::codec::{durable_body_from_json, durable_body_to_json, durable_json};
use super::super::kem::KeyPair;
use super::super::payload::{DurableBody, PACKET_NONCE_LEN, PERSIST_MAX_UNCOMPRESSED, TxPayload};
use super::super::{
    AEAD_NONCE_LEN, AeadNonce, ConversationId, EngineError, FragIndex, Json, PersistSeq, Secret,
    Tag, TagKey, TimeBin, UnixSeconds,
};
use super::group::group_live;
use super::helpers::*;
use super::query::*;
use super::state::*;
use super::{Engine, EngineState, FOLD_TAG, FOLD_VERSION, PERSIST_TAG};
use std::collections::{BTreeMap, BTreeSet};
impl Engine {
    /// Fold a snapshot of watermark txs. `WrongPhase` when a persist seq's tx
    /// is outside the watermark.
    pub fn fold(&self, state: EngineState) -> Result<FoldOk, EngineError> {
        let mut state = state;
        cap_frags(&mut state);
        let sealer = state
            .device
            .keys
            .as_ref()
            .map(|keys| keys.id)
            .ok_or(EngineError::MalformedPersist)?;
        let key = self.vault_key(super::super::limits::FOLD_INFO, sealer)?;
        let seq = state.next_seq;
        if seq.as_u64() == u64::MAX {
            return Err(EngineError::MalformedPersist);
        }
        if persist_outside_watermark(&state) {
            return Err(EngineError::WrongPhase);
        }
        if state.fold_seq == u64::MAX {
            return Err(EngineError::MalformedPersist);
        }
        let now = state.ticked.unwrap_or_default();
        let mut txs = Vec::new();
        let mut kept: BTreeSet<Tag> = BTreeSet::new();
        for (id, body) in state.body_pairs() {
            if !tx_watermarked(&state, id) {
                continue;
            }
            if payload_expire_at(&body.payload).is_some_and(|expires| expires <= now) {
                continue;
            }
            kept.insert(id);
            txs.push(Json::Object(vec![
                (
                    "tx_id".into(),
                    super::super::codec::bstr(self.suite.b64u(), id.as_bytes()),
                ),
                (
                    "body".into(),
                    durable_body_to_json(self.suite.b64u(), &body),
                ),
            ]));
        }
        let mut frags = Vec::new();
        for (tx_id, set) in &state.frags {
            let mut parts = Vec::new();
            for (i, frag) in &set.parts {
                parts.push(Json::Object(vec![
                    ("i".into(), Json::Number(i.as_u64())),
                    (
                        "frag".into(),
                        super::super::codec::bstr(self.suite.b64u(), frag),
                    ),
                ]));
            }
            frags.push(Json::Object(vec![
                (
                    "tx_id".into(),
                    super::super::codec::bstr(self.suite.b64u(), tx_id.as_bytes()),
                ),
                (
                    "conversation_id".into(),
                    super::super::codec::bstr(self.suite.b64u(), set.conversation_id.as_bytes()),
                ),
                (
                    "last_i".into(),
                    set.last_i
                        .map(|i| Json::Number(i.as_u64()))
                        .unwrap_or(Json::Null),
                ),
                ("parts".into(), Json::Array(parts)),
            ]));
        }
        let mut bins = Vec::new();
        for progress in state.bin_progress.values() {
            bins.push(Json::Object(vec![
                ("channel".into(), durable_json(&progress.channel)),
                (
                    "tag_key".into(),
                    super::super::codec::bstr(self.suite.b64u(), progress.tag_key.as_bytes()),
                ),
                (
                    "watermark".into(),
                    progress
                        .watermark
                        .map(|w| Json::Number(w.as_u64()))
                        .unwrap_or(Json::Null),
                ),
                (
                    "completed".into(),
                    Json::Array(
                        progress
                            .completed
                            .iter()
                            .copied()
                            .map(|b| Json::Number(b.as_u64()))
                            .collect(),
                    ),
                ),
            ]));
        }

        let mut persist_log = Vec::new();
        for (pseq, tx_id) in &state.persist_log {
            if !kept.contains(tx_id) {
                continue;
            }
            persist_log.push(Json::Object(vec![
                ("seq".into(), Json::Number(pseq.as_u64())),
                (
                    "tx_id".into(),
                    super::super::codec::bstr(self.suite.b64u(), tx_id.as_bytes()),
                ),
            ]));
        }
        let users = super::fold_tree::users_json(self.suite.b64u(), &state);
        let device = super::fold_tree::device_json(self.suite.b64u(), &state.device);
        let fold_seq = state.fold_seq;
        let next_fold_seq = fold_seq.saturating_add(1);
        let json = Json::Object(vec![
            ("type".into(), Json::String("v1-engine-snapshot".into())),
            ("next_seq".into(), Json::Number(seq.as_u64())),
            ("fold_seq".into(), Json::Number(next_fold_seq)),
            (
                "ticked".into(),
                state
                    .ticked
                    .map(|t| Json::Number(t.as_u64()))
                    .unwrap_or(Json::Null),
            ),
            ("txs".into(), Json::Array(txs)),
            ("users".into(), users),
            ("device".into(), device),
            ("frags".into(), Json::Array(frags)),
            ("bins".into(), Json::Array(bins)),
            ("persist_log".into(), Json::Array(persist_log)),
            (
                "writes".into(),
                Json::Array(
                    state
                        .writes
                        .iter()
                        .map(|write| durable_write_json(self.suite.b64u(), write))
                        .collect(),
                ),
            ),
            (
                "pending_intro_writes".into(),
                Json::Array(
                    state
                        .pending_intro_writes
                        .iter()
                        .map(|write| durable_write_json(self.suite.b64u(), write))
                        .collect(),
                ),
            ),
            (
                "handshake_holds".into(),
                Json::Array(
                    state
                        .handshake_holds
                        .iter()
                        .map(|hold| handshake_hold_json(self.suite.b64u(), hold))
                        .collect(),
                ),
            ),
            (
                "eph_writes".into(),
                Json::Array(
                    state
                        .eph_writes
                        .iter()
                        .map(|write| eph_write_json(self.suite.b64u(), write))
                        .collect(),
                ),
            ),
            (
                "stopped_notice".into(),
                Json::Array(
                    state
                        .stopped_notice
                        .iter()
                        .map(|(cid, bodies)| {
                            Json::Object(vec![
                                (
                                    "conversation_id".into(),
                                    super::super::codec::bstr(self.suite.b64u(), cid.as_bytes()),
                                ),
                                (
                                    "bodies".into(),
                                    Json::Array(
                                        bodies
                                            .iter()
                                            .map(|body| {
                                                super::super::codec::bstr(self.suite.b64u(), body)
                                            })
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        let canonical = self.suite.canonical_json().encode(&json);
        (canonical.len() <= PERSIST_MAX_UNCOMPRESSED)
            .then_some(())
            .ok_or(EngineError::BodyTooLarge)?;
        let packed = self.suite.compress().compress(&canonical);
        state.fold_seq = next_fold_seq;
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&FOLD_TAG);
        nonce_bytes[4..].copy_from_slice(&fold_seq.to_be_bytes());
        let ct = self
            .suite
            .aead()
            .seal(&key, &AeadNonce::from_bytes(nonce_bytes), b"", &packed);
        let mut snapshot = Vec::with_capacity(32 + AEAD_NONCE_LEN + ct.len());
        snapshot.extend_from_slice(sealer.as_bytes());
        snapshot.extend_from_slice(&nonce_bytes);
        snapshot.extend_from_slice(&ct);
        Ok(FoldOk {
            state,
            persist: Vec::new(),
            pings: Vec::new(),
            snapshot,
            seq,
        })
    }

    /// Apply a persist record.
    pub fn apply(
        &mut self,
        mut state: EngineState,
        persist: &[u8],
    ) -> Result<EngineState, EngineError> {
        let _ = self.require_dek()?;
        if persist.len() < super::super::limits::SEALER_ID_LEN + AEAD_NONCE_LEN {
            return Err(EngineError::MalformedPersist);
        }
        let sealer = super::super::DeviceId::from_bytes(
            persist[..super::super::limits::SEALER_ID_LEN]
                .try_into()
                .map_err(|_| EngineError::MalformedPersist)?,
        );
        let nonce_bytes: [u8; AEAD_NONCE_LEN] = persist[super::super::limits::SEALER_ID_LEN
            ..super::super::limits::SEALER_ID_LEN + AEAD_NONCE_LEN]
            .try_into()
            .map_err(|_| EngineError::MalformedPersist)?;
        if nonce_bytes[..super::super::limits::NONCE_TAG_LEN] != PERSIST_TAG {
            return Err(EngineError::MalformedPersist);
        }
        let key = self.vault_key(super::super::limits::PERSIST_INFO, sealer)?;
        let ct = &persist[super::super::limits::SEALER_ID_LEN + AEAD_NONCE_LEN..];
        let packed = self
            .suite
            .aead()
            .open(&key, &AeadNonce::from_bytes(nonce_bytes), b"", ct)
            .map_err(|_| EngineError::MalformedPersist)?;
        let canonical = self
            .suite
            .compress()
            .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
            .map_err(|_| EngineError::MalformedPersist)?;
        let json = self
            .suite
            .canonical_json()
            .decode(&canonical)
            .map_err(|_| EngineError::MalformedPersist)?;
        let (body, local, actor, record_tx) = self.persist_plain(&json)?;
        let seq = PersistSeq::from_u64(u64::from_be_bytes(
            nonce_bytes[4..]
                .try_into()
                .map_err(|_| EngineError::MalformedPersist)?,
        ));
        if seq.as_u64() == u64::MAX {
            return Err(EngineError::MalformedPersist);
        }
        let secret = match &body.payload {
            TxPayload::EngineInit
            | TxPayload::EngineSetDefaults { .. }
            | TxPayload::EngineCreateUser { .. }
            | TxPayload::EngineCreateIdentity { .. }
            | TxPayload::EngineDeleteUser { .. }
            | TxPayload::EngineDeleteIdentity { .. }
            | TxPayload::EngineSetDisplayName { .. }
            | TxPayload::EngineUnsetDisplayName { .. }
            | TxPayload::EngineSetProfilePic { .. }
            | TxPayload::EngineSetDeviceName { .. }
            | TxPayload::EngineKickDevice { .. } => {
                if body.conversation_id != self.engine_conversation_id()? {
                    return Err(EngineError::MalformedPersist);
                }
                self.engine_secret()?
            }
            _ => match self.conv_secret(&state, &body.conversation_id) {
                Ok(secret) => secret,
                Err(_) => {
                    let expected = record_tx.or_else(|| state.persist_log.get(&seq).copied());
                    let mut matches = Vec::new();
                    for (cid, ticket, _) in handshake_rows(&state) {
                        if cid == body.conversation_id || state.is_inviter(cid) {
                            continue;
                        }
                        if let TxPayload::Notice(notice) = &body.payload
                            && (ticket.persistents != notice.persistents
                                || ticket.expires != notice.expires)
                        {
                            continue;
                        }
                        if let Some(tx_id) = expected
                            && self.tx_id(&ticket.secret, &body.payload) != tx_id
                        {
                            continue;
                        }
                        matches.push((cid, ticket.secret));
                    }
                    let mut found = None;
                    if let [(cid, secret)] = matches.as_slice() {
                        if state.sort_of(body.conversation_id).is_some() {
                            return Err(EngineError::MalformedPersist);
                        }
                        rekey_conversation(&mut state, *cid, body.conversation_id);
                        found = Some(*secret);
                    }
                    found.ok_or(EngineError::UnknownIds)?
                }
            },
        };
        self.check_persist_actor(&state, &body, actor.as_deref())?;
        let tx_id = self.tx_id(&secret, &body.payload);
        if record_tx.is_some_and(|id| id != tx_id) {
            return Err(EngineError::MalformedPersist);
        }
        if let Some(mapped) = state.persist_log.get(&seq)
            && *mapped != tx_id
        {
            return Err(EngineError::MalformedPersist);
        }
        if let Some(existing) = state.body(&tx_id) {
            if existing.payload != body.payload {
                return Err(EngineError::Equivocation);
            }
            if seq.saturating_add(1) > state.next_seq {
                state.next_seq = seq.saturating_add(1);
            }
            state.persist_log.insert(seq, tx_id);
            #[rustfmt::skip]
            self.spawn_from_local_confirm(&mut state, existing.conversation_id, &existing.payload, actor.as_deref(), sealer)?;
            return Ok(state);
        }
        let kick = match &body.payload {
            TxPayload::EngineKickDevice { device_id } => Some(*device_id),
            _ => None,
        };
        let conversation_id = body.conversation_id;
        let engine_payload = body.payload.clone();
        let peer_hlc = body.hlc;
        self.apply_handshake_payload(&mut state, conversation_id, &engine_payload)?;
        self.gate_roster_sig(&state, conversation_id, &engine_payload)?;
        state.insert_body(tx_id, body)?;
        self.restore_local_handshake(&mut state, conversation_id, local)?;
        state.observe_hlc(peer_hlc);
        self.apply_engine_payload(&mut state, &engine_payload);
        if let Some(actor) = actor.as_deref()
            && let Some(sender) = state
                .sort_of(conversation_id)
                .and_then(|sort| actor_for(sort, actor))
            && let Some(chains) = state.established_mut(conversation_id)
        {
            chains.chat_senders.insert(tx_id, sender);
        }
        #[rustfmt::skip]
        self.spawn_from_local_confirm(&mut state, conversation_id, &engine_payload, actor.as_deref(), sealer)?;
        #[rustfmt::skip]
        self.apply_group_payload_from(&mut state, conversation_id, &engine_payload, actor.as_deref())?;
        self.absorb_peer_wraps(&mut state, conversation_id);
        if let Some(device_id) = kick {
            self.note_device_kick(&mut state, device_id)?;
        }
        if seq.saturating_add(1) > state.next_seq {
            state.next_seq = seq.saturating_add(1);
        }
        state.persist_log.insert(seq, tx_id);
        let _ = PACKET_NONCE_LEN;
        Ok(state)
    }

    fn spawn_from_local_confirm(
        &self,
        state: &mut EngineState,
        conversation_id: ConversationId,
        payload: &TxPayload,
        actor: Option<&[u8]>,
        sealer: super::super::DeviceId,
    ) -> Result<(), EngineError> {
        let local_actor = actor.is_some_and(|bytes| {
            super::live::local_material(self, state, conversation_id)
                .is_some_and(|(local, _)| bytes == local.as_bytes())
        });
        let local_sealer = state
            .device
            .keys
            .as_ref()
            .is_some_and(|keys| keys.id == sealer);
        let local_handshake_confirm = actor.is_some()
            && matches!(
                state.sort_of(conversation_id),
                Some(
                    super::super::payload::ConversationSort::HandshakeDm
                        | super::super::payload::ConversationSort::HandshakeSync
                )
            );
        if matches!(payload, TxPayload::Confirm)
            && (local_actor || (local_handshake_confirm && local_sealer))
        {
            self.spawn_child(state, conversation_id)?;
        }
        Ok(())
    }

    /// Apply a folded snapshot.
    pub fn apply_folded(&self, snapshot: &[u8]) -> Result<EngineState, EngineError> {
        let _ = self.require_dek()?;
        if snapshot.len() < 32 + AEAD_NONCE_LEN {
            return Err(EngineError::MalformedPersist);
        }
        let sealer = super::super::DeviceId::from_bytes(
            snapshot[..32]
                .try_into()
                .map_err(|_| EngineError::MalformedPersist)?,
        );
        let nonce_bytes: [u8; AEAD_NONCE_LEN] = snapshot[32..32 + AEAD_NONCE_LEN]
            .try_into()
            .map_err(|_| EngineError::MalformedPersist)?;
        let ver = u32::from_be_bytes(
            nonce_bytes[..4]
                .try_into()
                .map_err(|_| EngineError::MalformedPersist)?,
        );
        if ver != FOLD_VERSION {
            return Err(EngineError::MalformedPersist);
        }
        let key = self.vault_key(super::super::limits::FOLD_INFO, sealer)?;
        let packed = self
            .suite
            .aead()
            .open(
                &key,
                &AeadNonce::from_bytes(nonce_bytes),
                b"",
                &snapshot[32 + AEAD_NONCE_LEN..],
            )
            .map_err(|_| EngineError::MalformedPersist)?;
        let canonical = self
            .suite
            .compress()
            .decompress(&packed, PERSIST_MAX_UNCOMPRESSED)
            .map_err(|_| EngineError::MalformedPersist)?;
        let json = self
            .suite
            .canonical_json()
            .decode(&canonical)
            .map_err(|_| EngineError::MalformedPersist)?;
        let Json::Object(members) = json else {
            return Err(EngineError::MalformedPersist);
        };
        const SNAPSHOT_KEYS: &[&str] = &[
            "type",
            "next_seq",
            "fold_seq",
            "ticked",
            "txs",
            "users",
            "device",
            "frags",
            "bins",
            "persist_log",
            "writes",
            "pending_intro_writes",
            "handshake_holds",
            "eph_writes",
            "stopped_notice",
        ];
        if members
            .iter()
            .any(|(k, _)| !SNAPSHOT_KEYS.contains(&k.as_str()))
        {
            return Err(EngineError::MalformedPersist);
        }
        let get = |k: &str| members.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        match get("type") {
            Some(Json::String(kind)) if kind == "v1-engine-snapshot" => {}
            _ => return Err(EngineError::MalformedPersist),
        }
        let Json::Number(next_seq) = get("next_seq").ok_or(EngineError::MalformedPersist)? else {
            return Err(EngineError::MalformedPersist);
        };
        if *next_seq == u64::MAX {
            return Err(EngineError::MalformedPersist);
        }
        let ticked = match get("ticked") {
            Some(Json::Null) | None => None,
            Some(Json::Number(n)) => Some(UnixSeconds::from_u64(*n)),
            _ => return Err(EngineError::MalformedPersist),
        };
        let mut state = EngineState::new();
        state.next_seq = PersistSeq::from_u64(*next_seq);
        state.fold_seq = match get("fold_seq") {
            Some(Json::Number(n)) if *n != u64::MAX => *n,
            _ => return Err(EngineError::MalformedPersist),
        };
        state.ticked = ticked;
        let mut pending_txs = Vec::new();
        if let Some(txs_value) = get("txs") {
            let Json::Array(txs) = txs_value else {
                return Err(EngineError::MalformedPersist);
            };
            for item in txs {
                let Json::Object(m) = item else {
                    return Err(EngineError::MalformedPersist);
                };
                if m.iter().any(|(k, _)| k != "tx_id" && k != "body") {
                    return Err(EngineError::MalformedPersist);
                }
                let getm = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Json::String(id_s) = getm("tx_id").ok_or(EngineError::MalformedPersist)? else {
                    return Err(EngineError::MalformedPersist);
                };
                let id_v = self
                    .suite
                    .b64u()
                    .decode(id_s)
                    .map_err(|_| EngineError::MalformedPersist)?;
                let tx_id =
                    Tag::from_bytes(id_v.try_into().map_err(|_| EngineError::MalformedPersist)?);
                let body = durable_body_from_json(
                    self.suite.b64u(),
                    getm("body").ok_or(EngineError::MalformedPersist)?,
                )
                .map_err(|_| EngineError::MalformedPersist)?;
                pending_txs.push((tx_id, body));
            }
        }
        if let Some(Json::Array(items)) = get("frags") {
            let mut by_cid: BTreeMap<ConversationId, usize> = BTreeMap::new();
            for item in items {
                let Json::Object(m) = item else {
                    return Err(EngineError::MalformedPersist);
                };
                let getm = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                #[rustfmt::skip]
                let tx_id = decode_fold32(self.suite.b64u(), getm("tx_id").ok_or(EngineError::MalformedPersist)?)?;
                let conversation_id = decode_fold32(
                    self.suite.b64u(),
                    getm("conversation_id").ok_or(EngineError::MalformedPersist)?,
                )?;
                let cid = ConversationId::from_bytes(conversation_id);
                let n = by_cid.entry(cid).or_insert(0);
                *n = n.saturating_add(1);
                if *n > super::super::limits::FRAG_SETS_PER_CONVERSATION {
                    return Err(EngineError::MalformedPersist);
                }
                let last_i = match getm("last_i") {
                    Some(Json::Null) | None => None,
                    Some(Json::Number(n)) => Some(FragIndex::from_u64(*n)),
                    _ => return Err(EngineError::MalformedPersist),
                };
                let Json::Array(parts_v) = getm("parts").ok_or(EngineError::MalformedPersist)?
                else {
                    return Err(EngineError::MalformedPersist);
                };
                let mut parts = BTreeMap::new();
                for part in parts_v {
                    let Json::Object(pm) = part else {
                        return Err(EngineError::MalformedPersist);
                    };
                    let getp = |k: &str| pm.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                    let Json::Number(i) = getp("i").ok_or(EngineError::MalformedPersist)? else {
                        return Err(EngineError::MalformedPersist);
                    };
                    let frag = decode_fold_bstr(
                        self.suite.b64u(),
                        getp("frag").ok_or(EngineError::MalformedPersist)?,
                    )?;
                    parts.insert(FragIndex::from_u64(*i), frag);
                }
                state.frags.insert(
                    Tag::from_bytes(tx_id),
                    FragSet {
                        conversation_id: cid,
                        parts,
                        last_i,
                    },
                );
            }
        } else if get("frags").is_some() {
            return Err(EngineError::MalformedPersist);
        }
        if let Some(Json::Array(items)) = get("bins") {
            for item in items {
                let Json::Object(m) = item else {
                    return Err(EngineError::MalformedPersist);
                };
                let getm = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let channel =
                    parse_fold_channel(getm("channel").ok_or(EngineError::MalformedPersist)?)?;
                let tag_key = decode_fold32(
                    self.suite.b64u(),
                    getm("tag_key").ok_or(EngineError::MalformedPersist)?,
                )?;
                let watermark = match getm("watermark").ok_or(EngineError::MalformedPersist)? {
                    Json::Null => None,
                    Json::Number(n) => Some(TimeBin::from_u64(*n)),
                    _ => return Err(EngineError::MalformedPersist),
                };
                let Json::Array(completed_v) =
                    getm("completed").ok_or(EngineError::MalformedPersist)?
                else {
                    return Err(EngineError::MalformedPersist);
                };
                let mut completed = BTreeSet::new();
                for c in completed_v {
                    let Json::Number(n) = c else {
                        return Err(EngineError::MalformedPersist);
                    };
                    completed.insert(TimeBin::from_u64(*n));
                }
                let key = progress_key(&channel, &TagKey::from_bytes(tag_key));
                state.bin_progress.insert(
                    key,
                    BinProgress {
                        channel,
                        tag_key: TagKey::from_bytes(tag_key),
                        watermark,
                        completed,
                    },
                );
            }
        } else if get("bins").is_some() {
            return Err(EngineError::MalformedPersist);
        }
        if let Some(Json::Array(items)) = get("persist_log") {
            for item in items {
                let Json::Object(m) = item else {
                    return Err(EngineError::MalformedPersist);
                };
                let getm = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Json::Number(pseq) = getm("seq").ok_or(EngineError::MalformedPersist)? else {
                    return Err(EngineError::MalformedPersist);
                };
                if *pseq == u64::MAX {
                    return Err(EngineError::MalformedPersist);
                }
                #[rustfmt::skip]
                let tx_id = Tag::from_bytes(decode_fold32(self.suite.b64u(), getm("tx_id").ok_or(EngineError::MalformedPersist)?)?);
                let seq = PersistSeq::from_u64(*pseq);
                if state.persist_log.contains_key(&seq) {
                    return Err(EngineError::MalformedPersist);
                }
                state.persist_log.insert(seq, tx_id);
            }
        } else if get("persist_log").is_some() {
            return Err(EngineError::MalformedPersist);
        }
        state.writes = parse_durable_writes(self.suite.b64u(), get("writes"))?;
        state.pending_intro_writes =
            parse_durable_writes(self.suite.b64u(), get("pending_intro_writes"))?;
        state.handshake_holds = parse_handshake_holds(self.suite.b64u(), get("handshake_holds"))?;
        state.eph_writes = parse_eph_writes(self.suite.b64u(), get("eph_writes"))?;
        if let Some(Json::Array(items)) = get("stopped_notice") {
            for item in items {
                let Json::Object(m) = item else {
                    return Err(EngineError::MalformedPersist);
                };
                let getm = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let cid = ConversationId::from_bytes(decode_fold32(
                    self.suite.b64u(),
                    getm("conversation_id").ok_or(EngineError::MalformedPersist)?,
                )?);
                let Json::Array(bodies_v) = getm("bodies").ok_or(EngineError::MalformedPersist)?
                else {
                    return Err(EngineError::MalformedPersist);
                };
                let mut bodies = BTreeSet::new();
                for body in bodies_v {
                    bodies.insert(decode_fold_bstr(self.suite.b64u(), body)?);
                }
                state.stopped_notice.insert(cid, bodies);
            }
        } else if get("stopped_notice").is_some() {
            return Err(EngineError::MalformedPersist);
        }
        if let Some(users) = get("users") {
            super::fold_tree::install_users(self.suite.b64u(), &mut state, users)?;
        }
        if let Some(device) = get("device") {
            super::fold_tree::install_device(self.suite.b64u(), &mut state, device)?;
        }
        for (tx_id, body) in pending_txs {
            let secret = match &body.payload {
                TxPayload::EngineInit
                | TxPayload::EngineSetDefaults { .. }
                | TxPayload::EngineCreateUser { .. }
                | TxPayload::EngineCreateIdentity { .. }
                | TxPayload::EngineDeleteUser { .. }
                | TxPayload::EngineDeleteIdentity { .. }
                | TxPayload::EngineSetDisplayName { .. }
                | TxPayload::EngineUnsetDisplayName { .. }
                | TxPayload::EngineSetProfilePic { .. }
                | TxPayload::EngineSetDeviceName { .. }
                | TxPayload::EngineKickDevice { .. } => {
                    if body.conversation_id != self.engine_conversation_id()? {
                        return Err(EngineError::MalformedPersist);
                    }
                    self.engine_secret()?
                }
                _ => self.conv_secret(&state, &body.conversation_id)?,
            };
            if self.tx_id(&secret, &body.payload) != tx_id
                && !group_live(&state, body.conversation_id).is_some_and(|live| {
                    live.prior_secrets
                        .iter()
                        .any(|prior| self.tx_id(prior, &body.payload) == tx_id)
                })
            {
                return Err(EngineError::MalformedPersist);
            }
            state
                .insert_body(tx_id, body)
                .map_err(|_| EngineError::MalformedPersist)?;
        }
        state.restore_hlc();
        Ok(state)
    }
}

fn persist_body_without_actor(
    b64u: &dyn super::super::Base64Url,
    json: &Json,
) -> Option<DurableBody> {
    let Json::Object(members) = json else {
        return None;
    };
    if members.iter().any(|(k, _)| k == "actor") {
        return None;
    }
    if !members.iter().any(|(k, _)| k == "tx_id") {
        return None;
    }
    let body_members: Vec<_> = members
        .iter()
        .filter(|(k, _)| k != "tx_id")
        .cloned()
        .collect();
    durable_body_from_json(b64u, &Json::Object(body_members)).ok()
}

fn json_members(json: &Json) -> &[(String, Json)] {
    match json {
        Json::Object(members) => members,
        _ => &[],
    }
}

fn persist_tx_id(b64u: &dyn super::super::Base64Url, members: &[(String, Json)]) -> Option<Tag> {
    let Json::String(id) = members.iter().find(|(k, _)| k == "tx_id").map(|(_, v)| v)? else {
        return None;
    };
    let bytes: [u8; 32] = b64u.decode(id).ok()?.try_into().ok()?;
    Some(Tag::from_bytes(bytes))
}

fn persist_body_with_actor(
    b64u: &dyn super::super::Base64Url,
    json: &Json,
) -> Option<(DurableBody, Vec<u8>)> {
    let Json::Object(members) = json else {
        return None;
    };
    let actor = members.iter().find(|(k, _)| k == "actor").map(|(_, v)| v)?;
    let body_members: Vec<_> = members
        .iter()
        .filter(|(k, _)| k != "actor" && k != "tx_id")
        .cloned()
        .collect();
    let body = durable_body_from_json(b64u, &Json::Object(body_members)).ok()?;
    let Json::String(actor) = actor else {
        return None;
    };
    let bytes = b64u.decode(actor).ok()?;
    Some((body, bytes))
}

fn cap_frags(state: &mut EngineState) {
    let mut by_cid: BTreeMap<ConversationId, Vec<Tag>> = BTreeMap::new();
    for (tx_id, set) in &state.frags {
        by_cid.entry(set.conversation_id).or_default().push(*tx_id);
    }
    for ids in by_cid.values() {
        if ids.len() <= 32 {
            continue;
        }
        for tx_id in ids.iter().skip(32) {
            state.frags.remove(tx_id);
        }
    }
}

fn handshake_hold_json(b64u: &dyn super::super::Base64Url, hold: &HandshakeHold) -> Json {
    Json::Object(vec![
        (
            "conversation_id".into(),
            super::super::codec::bstr(b64u, hold.conversation_id.as_bytes()),
        ),
        (
            "channel".into(),
            super::super::codec::durable_json(&hold.write.channel),
        ),
        (
            "tag".into(),
            super::super::codec::bstr(b64u, hold.write.tag.as_bytes()),
        ),
        (
            "body".into(),
            super::super::codec::bstr(b64u, &hold.write.body),
        ),
    ])
}

fn durable_write_json(b64u: &dyn super::super::Base64Url, write: &DurableWrite) -> Json {
    Json::Object(vec![
        (
            "channel".into(),
            super::super::codec::durable_json(&write.channel),
        ),
        (
            "tag".into(),
            super::super::codec::bstr(b64u, write.tag.as_bytes()),
        ),
        ("body".into(), super::super::codec::bstr(b64u, &write.body)),
    ])
}

fn eph_write_json(b64u: &dyn super::super::Base64Url, write: &EphemeralWrite) -> Json {
    Json::Object(vec![
        (
            "channel".into(),
            super::super::codec::ephemeral_json(&write.channel),
        ),
        (
            "tag".into(),
            super::super::codec::bstr(b64u, write.tag.as_bytes()),
        ),
        ("body".into(), super::super::codec::bstr(b64u, &write.body)),
    ])
}

fn parse_handshake_holds(
    b64u: &dyn super::super::Base64Url,
    value: Option<&Json>,
) -> Result<Vec<HandshakeHold>, EngineError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Json::Array(items) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let mut out = Vec::new();
    for item in items {
        let Json::Object(m) = item else {
            return Err(EngineError::MalformedPersist);
        };
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        #[rustfmt::skip]
        let conversation_id = ConversationId::from_bytes(decode_fold32(b64u, get("conversation_id").ok_or(EngineError::MalformedPersist)?)?);
        let channel = parse_fold_channel(get("channel").ok_or(EngineError::MalformedPersist)?)?;
        #[rustfmt::skip]
        let tag = Tag::from_bytes(decode_fold32(b64u, get("tag").ok_or(EngineError::MalformedPersist)?)?);
        let body = decode_fold_bstr(b64u, get("body").ok_or(EngineError::MalformedPersist)?)?;
        if body.len() != super::super::payload::PACKET_LEN {
            return Err(EngineError::MalformedPersist);
        }
        out.push(HandshakeHold {
            conversation_id,
            write: DurableWrite { channel, tag, body },
        });
    }
    Ok(out)
}

fn parse_durable_writes(
    b64u: &dyn super::super::Base64Url,
    value: Option<&Json>,
) -> Result<Vec<DurableWrite>, EngineError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Json::Array(items) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let mut out = Vec::new();
    for item in items {
        let Json::Object(m) = item else {
            return Err(EngineError::MalformedPersist);
        };
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let channel = parse_fold_channel(get("channel").ok_or(EngineError::MalformedPersist)?)?;
        let tag = Tag::from_bytes(decode_fold32(
            b64u,
            get("tag").ok_or(EngineError::MalformedPersist)?,
        )?);
        let body = decode_fold_bstr(b64u, get("body").ok_or(EngineError::MalformedPersist)?)?;
        if body.len() != super::super::payload::PACKET_LEN {
            return Err(EngineError::MalformedPersist);
        }
        out.push(DurableWrite { channel, tag, body });
    }
    Ok(out)
}

fn parse_eph_writes(
    b64u: &dyn super::super::Base64Url,
    value: Option<&Json>,
) -> Result<Vec<EphemeralWrite>, EngineError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Json::Array(items) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let mut out = Vec::new();
    for item in items {
        let Json::Object(m) = item else {
            return Err(EngineError::MalformedPersist);
        };
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let channel = parse_fold_eph_channel(get("channel").ok_or(EngineError::MalformedPersist)?)?;
        let tag = Tag::from_bytes(decode_fold32(
            b64u,
            get("tag").ok_or(EngineError::MalformedPersist)?,
        )?);
        let body = decode_fold_bstr(b64u, get("body").ok_or(EngineError::MalformedPersist)?)?;
        if body.len() != super::super::payload::PACKET_LEN {
            return Err(EngineError::MalformedPersist);
        }
        out.push(EphemeralWrite { channel, tag, body });
    }
    Ok(out)
}

fn parse_fold_eph_channel(value: &Json) -> Result<super::super::EphemeralChannel, EngineError> {
    let Json::Object(m) = value else {
        return Err(EngineError::MalformedPersist);
    };
    let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v);
    let Json::String(kind) = get("kind").ok_or(EngineError::MalformedPersist)? else {
        return Err(EngineError::MalformedPersist);
    };
    let Json::String(address) = get("address").ok_or(EngineError::MalformedPersist)? else {
        return Err(EngineError::MalformedPersist);
    };
    let kind =
        super::super::Kind::try_from(kind.as_str()).map_err(|_| EngineError::MalformedPersist)?;
    let address = super::super::Address::try_from(address.as_str())
        .map_err(|_| EngineError::MalformedPersist)?;
    Ok(super::super::EphemeralChannel::new(kind, address))
}

enum LocalHandshake {
    Invitee {
        intake: KeyPair,
        shared_inviter: Secret,
    },
    Inviter {
        shared_inviter: Secret,
        shared_invitee: Secret,
    },
}

type PersistPlain = (
    DurableBody,
    Option<LocalHandshake>,
    Option<Vec<u8>>,
    Option<Tag>,
);

impl Engine {
    pub(super) fn check_persist_actor(
        &self,
        state: &EngineState,
        body: &DurableBody,
        actor: Option<&[u8]>,
    ) -> Result<(), EngineError> {
        use super::super::payload::ConversationSort;
        match state.sort_of(body.conversation_id) {
            Some(ConversationSort::HandshakeDm | ConversationSort::HandshakeSync) => {
                if actor.is_some_and(|bytes| !bytes.is_empty()) {
                    return Err(EngineError::MalformedPersist);
                }
            }
            Some(ConversationSort::DirectMessage | ConversationSort::Group) => {
                let Some(bytes) = actor else {
                    return Err(EngineError::MalformedPersist);
                };
                let Some(policy) = super::ratchet::conversation_policy(state, body.conversation_id)
                else {
                    return Err(EngineError::MalformedPersist);
                };
                if bytes.len() != super::super::sign_pk_len(policy) {
                    return Err(EngineError::MalformedPersist);
                }
            }
            Some(ConversationSort::Synchronization) => {
                if actor.is_none_or(|bytes| bytes.len() != 32) {
                    return Err(EngineError::MalformedPersist);
                }
            }
            Some(ConversationSort::Engine) | None => {
                if actor.is_some_and(|bytes| !bytes.is_empty()) {
                    return Err(EngineError::MalformedPersist);
                }
            }
        }
        Ok(())
    }

    fn persist_plain(&self, json: &Json) -> Result<PersistPlain, EngineError> {
        if let Ok(body) = durable_body_from_json(self.suite.b64u(), json) {
            return Ok((
                body,
                None,
                None,
                persist_tx_id(self.suite.b64u(), json_members(json)),
            ));
        }
        if let Some(body) = persist_body_without_actor(self.suite.b64u(), json) {
            return Ok((
                body,
                None,
                None,
                persist_tx_id(self.suite.b64u(), json_members(json)),
            ));
        }
        if let Some((body, actor)) = persist_body_with_actor(self.suite.b64u(), json) {
            return Ok((
                body,
                None,
                Some(actor),
                persist_tx_id(self.suite.b64u(), json_members(json)),
            ));
        }
        let Json::Object(members) = json else {
            return Err(EngineError::MalformedPersist);
        };
        let get = |k: &str| members.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let Some(Json::String(kind)) = get("type") else {
            return Err(EngineError::MalformedPersist);
        };
        let body = durable_body_from_json(
            self.suite.b64u(),
            get("body").ok_or(EngineError::MalformedPersist)?,
        )
        .map_err(|_| EngineError::MalformedPersist)?;
        match kind.as_str() {
            "v1-persist-local-invitee-intro" => {
                if members.iter().any(|(k, _)| {
                    !matches!(k.as_str(), "type" | "body" | "intake" | "shared_inviter")
                }) {
                    return Err(EngineError::MalformedPersist);
                }
                let (pk, sk) = parse_fold_keypair(
                    self.suite.b64u(),
                    get("intake").ok_or(EngineError::MalformedPersist)?,
                )?;
                let shared = decode_fold32(
                    self.suite.b64u(),
                    get("shared_inviter").ok_or(EngineError::MalformedPersist)?,
                )?;
                Ok((
                    body,
                    Some(LocalHandshake::Invitee {
                        intake: KeyPair::from_parts(pk, sk),
                        shared_inviter: Secret::from_bytes(shared),
                    }),
                    None,
                    persist_tx_id(self.suite.b64u(), members),
                ))
            }
            "v1-persist-local-inviter-intro" => {
                if members.iter().any(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "type" | "body" | "shared_inviter" | "shared_invitee"
                    )
                }) {
                    return Err(EngineError::MalformedPersist);
                }
                let shared_inviter = decode_fold32(
                    self.suite.b64u(),
                    get("shared_inviter").ok_or(EngineError::MalformedPersist)?,
                )?;
                let shared_invitee = decode_fold32(
                    self.suite.b64u(),
                    get("shared_invitee").ok_or(EngineError::MalformedPersist)?,
                )?;
                Ok((
                    body,
                    Some(LocalHandshake::Inviter {
                        shared_inviter: Secret::from_bytes(shared_inviter),
                        shared_invitee: Secret::from_bytes(shared_invitee),
                    }),
                    None,
                    persist_tx_id(self.suite.b64u(), members),
                ))
            }
            _ => Err(EngineError::MalformedPersist),
        }
    }

    fn restore_local_handshake(
        &self,
        state: &mut EngineState,
        cid: ConversationId,
        local: Option<LocalHandshake>,
    ) -> Result<(), EngineError> {
        let Some(local) = local else {
            return Ok(());
        };
        match local {
            LocalHandshake::Invitee {
                intake,
                shared_inviter,
            } => {
                if state.party(cid).map(|p| p.kind())
                    == Some(super::party::PhaseKind::InviteReceived)
                    && let Some(mut party) = state.party_mut(cid)
                    && let Some(invitee) = party.invitee_mut()
                {
                    let _ = invitee.mint_intro(intake, shared_inviter);
                }
            }
            LocalHandshake::Inviter {
                shared_inviter,
                shared_invitee,
            } => {
                if state.party(cid).map(|p| p.kind()) == Some(super::party::PhaseKind::NoticePinned)
                    && let Some(mut party) = state.party_mut(cid)
                    && let Some(inviter) = party.inviter_mut()
                {
                    let _ = inviter.mint_intro(shared_inviter, shared_invitee);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod persist_plain_helpers {
    use super::*;
    use crate::protocol::v1::fixtures::test_engine;

    #[test]
    fn persist_tx_id_helpers_cover_non_object_and_bad_ids() {
        let engine = test_engine();
        assert!(json_members(&Json::Array(vec![])).is_empty());
        assert!(persist_tx_id(engine.suite.b64u(), &[]).is_none());
        assert!(persist_tx_id(engine.suite.b64u(), &[("tx_id".into(), Json::Number(1))]).is_none());
        assert!(
            persist_tx_id(
                engine.suite.b64u(),
                &[("tx_id".into(), Json::String("aa".into()))]
            )
            .is_none()
        );
    }
}
