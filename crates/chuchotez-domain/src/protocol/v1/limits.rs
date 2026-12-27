//! Named protocol bounds and vault labels.

/// Passphrase UTF-8 length floor.
pub const PASSPHRASE_MIN_LEN: usize = 8;

/// Passphrase UTF-8 length ceiling.
pub const PASSPHRASE_MAX_LEN: usize = 1024;

/// Incomplete fragment sets kept per conversation.
pub const FRAG_SETS_PER_CONVERSATION: usize = 32;

/// Group member cap, including the owner.
pub const GROUP_MEMBER_CAP: usize = 32;

/// `sendMedia` attachment count ceiling.
pub const MEDIA_ATTACHMENT_MAX: usize = 4;

/// MIME type UTF-8 length ceiling.
pub const MIME_MAX_LEN: usize = 128;

/// Filename UTF-8 length ceiling.
pub const FILENAME_MAX_LEN: usize = 256;

/// Chat body and caption UTF-8 length ceiling.
pub const CHAT_UTF8_MAX: usize = 16_384;

/// Chat body and caption character ceiling.
pub const CHAT_CHAR_MAX: usize = 4096;

/// Reaction emoji UTF-8 length ceiling.
pub const EMOJI_MAX_LEN: usize = 32;

/// Persist and fold sealer id length.
pub const SEALER_ID_LEN: usize = 32;

/// Persist and fold nonce tag length.
pub const NONCE_TAG_LEN: usize = 4;

/// Argon2id salt length.
pub const VAULT_SALT_LEN: usize = 16;

/// Milliseconds in one Unix second.
pub const WALL_MS_PER_SEC: u64 = 1000;

/// Ticket host-string length ceiling.
pub const TICKET_HOST_MAX_LEN: usize = 8192;

/// Engine expand label.
pub const ENGINE_INFO: &[u8] = b"chuchotez/1/engine";

/// Engine id MAC label.
pub const ENGINE_ID_INFO: &[u8] = b"chuchotez/1/engine-id";

/// Transaction id MAC label.
pub const TX_ID_INFO: &[u8] = b"chuchotez/1/tx-id";

/// Persist key expand label.
pub const PERSIST_INFO: &[u8] = b"chuchotez/1/persist";

/// Fold key expand label.
pub const FOLD_INFO: &[u8] = b"chuchotez/1/fold";

/// Handshake invite tag label.
pub const HANDSHAKE_INVITE_INFO: &[u8] = b"chuchotez/1/handshake-invite";

/// Media key expand label prefix.
pub const MEDIA_INFO: &[u8] = b"chuchotez/1/media";

/// Group secret expand label.
pub const GROUP_SECRET_INFO: &[u8] = b"chuchotez/1/group-secret";

/// Group rekey expand label prefix.
pub const GROUP_REKEY_INFO: &[u8] = b"chuchotez/1/group-rekey";

/// Sync rekey expand label prefix.
pub const SYNC_REKEY_INFO: &[u8] = b"chuchotez/1/sync-rekey";

/// Sync DEK expand label.
pub const SYNC_DEK_INFO: &[u8] = b"chuchotez/1/sync-dek";
