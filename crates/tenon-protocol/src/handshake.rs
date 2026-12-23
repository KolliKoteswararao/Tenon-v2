//! "Agent-TCP": `SYN` → `SYN-ACK` → `ACK`, plus `HOLD`, `RST` and the signed
//! proof carried by every request after the handshake.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_hex;
use crate::crypto::{CryptoError, KeyRing, Keypair, PublicKey, Signable, Signed, random_hex};
use crate::lock::{DriftMode, DriftVerdict, LockError, McpLock};
use crate::store::{PendingHandshake, Scope, Session, SessionStore, StoreError};
use crate::taint::TaintState;
use crate::{MAX_SKEW_MS, within_skew};

// HTTP header names are case-insensitive; these are lowercase for HTTP/2.
pub const H_PHASE: &str = "x-tenon-phase";
pub const H_CLIENT_ID: &str = "x-tenon-client-id";
pub const H_KID: &str = "x-tenon-kid";
pub const H_LOCK_HASH: &str = "x-tenon-expected-lock-hash";
pub const H_SCOPE: &str = "x-tenon-requested-scope";
pub const H_TIMESTAMP: &str = "x-tenon-timestamp";
pub const H_NONCE: &str = "x-tenon-nonce";
pub const H_SIG: &str = "x-tenon-sig";
pub const H_SESSION_ID: &str = "x-tenon-session-id";
pub const H_SEQ: &str = "x-tenon-seq";
/// Sent with an `ACK` by a client that is already tainted.
pub const H_TAINT: &str = "x-tenon-taint";

/// Key under JSON-RPC `_meta` that carries a [`Frame`] on transports without headers.
pub const META_KEY: &str = "dev.tenon/frame";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynBody {
    pub client_id: String,
    pub expected_lock_hash: String,
    pub requested_scope: BTreeSet<Scope>,
    pub timestamp_ms: u64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynAckBody {
    pub session_id: String,
    pub client_id: String,
    pub client_nonce: String,
    pub server_nonce: String,
    pub granted_scope: BTreeSet<Scope>,
    pub lock: McpLock,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckBody {
    pub session_id: String,
    pub client_id: String,
    pub server_nonce: String,
    pub accepted_lock_hash: String,
    pub quarantined: BTreeSet<String>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldBody {
    pub session_id: String,
    pub request_id: String,
    pub tool: String,
    pub reason: String,
    /// The complete change awaiting approval, never truncated.
    pub diff: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RstReason {
    SchemaDriftRugPull,
    BadSignature,
    UnknownIdentity,
    ClockSkew,
    ReplayDetected,
    HandshakeMismatch,
    SessionUnknown,
    ScopeDenied,
    ToolQuarantined,
    QuotaExceeded,
    KilledByUser,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RstBody {
    pub session_id: Option<String>,
    /// The `SYN` nonce being refused, when there is no session yet.
    pub in_reply_to: Option<String>,
    pub reason: RstReason,
    pub detail: String,
    pub timestamp_ms: u64,
}

/// The client's taint, carried into a new session. Taint only ever adds, so a
/// session that has been reset cannot be used to wash it off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintBody {
    pub session_id: String,
    pub client_id: String,
    pub taint: TaintState,
    pub timestamp_ms: u64,
}

/// Covers the exact request bytes and their position in the session. Tool name
/// and scope are deliberately absent: the shield derives them from the payload
/// and never trusts a client's description of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBody {
    pub session_id: String,
    pub seq: u64,
    pub payload_sha256: String,
}

impl Signable for SynBody {
    const DOMAIN: &'static str = "tenon/v1/syn";
}
impl Signable for SynAckBody {
    const DOMAIN: &'static str = "tenon/v1/syn-ack";
}
impl Signable for AckBody {
    const DOMAIN: &'static str = "tenon/v1/ack";
}
impl Signable for HoldBody {
    const DOMAIN: &'static str = "tenon/v1/hold";
}
impl Signable for RstBody {
    const DOMAIN: &'static str = "tenon/v1/rst";
}
impl Signable for TaintBody {
    const DOMAIN: &'static str = "tenon/v1/taint";
}
impl Signable for RequestBody {
    const DOMAIN: &'static str = "tenon/v1/request";
}

pub type Syn = Signed<SynBody>;
pub type SynAck = Signed<SynAckBody>;
pub type Ack = Signed<AckBody>;
pub type Hold = Signed<HoldBody>;
pub type Taint = Signed<TaintBody>;
pub type Rst = Signed<RstBody>;
pub type RequestProof = Signed<RequestBody>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", content = "frame")]
pub enum Frame {
    #[serde(rename = "SYN")]
    Syn(Syn),
    #[serde(rename = "SYN-ACK")]
    SynAck(SynAck),
    #[serde(rename = "ACK")]
    Ack(Ack),
    #[serde(rename = "HOLD")]
    Hold(Hold),
    #[serde(rename = "RST")]
    Rst(Rst),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error("missing header `{0}`")]
    Missing(&'static str),
    #[error("invalid header `{0}`")]
    Invalid(&'static str),
}

fn required(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<String, HeaderError> {
    get(name).ok_or(HeaderError::Missing(name))
}

fn number(get: &impl Fn(&str) -> Option<String>, name: &'static str) -> Result<u64, HeaderError> {
    required(get, name)?
        .parse()
        .map_err(|_| HeaderError::Invalid(name))
}

fn phase(get: &impl Fn(&str) -> Option<String>, expected: &str) -> Result<(), HeaderError> {
    if required(get, H_PHASE)? == expected {
        Ok(())
    } else {
        Err(HeaderError::Invalid(H_PHASE))
    }
}

/// Client ids travel in headers and log lines, so the alphabet is restricted.
pub fn valid_client_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

impl Signed<SynBody> {
    pub fn to_headers(&self) -> Vec<(&'static str, String)> {
        let scope: Vec<&str> = self
            .body
            .requested_scope
            .iter()
            .map(|s| s.as_str())
            .collect();
        vec![
            (H_PHASE, "SYN".into()),
            (H_CLIENT_ID, self.body.client_id.clone()),
            (H_KID, self.kid.clone()),
            (H_LOCK_HASH, self.body.expected_lock_hash.clone()),
            (H_SCOPE, scope.join(",")),
            (H_TIMESTAMP, self.body.timestamp_ms.to_string()),
            (H_NONCE, self.body.nonce.clone()),
            (H_SIG, self.signature.clone()),
        ]
    }

    pub fn from_headers(get: impl Fn(&str) -> Option<String>) -> Result<Self, HeaderError> {
        phase(&get, "SYN")?;
        let requested_scope = required(&get, H_SCOPE)?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| Scope::parse(s).ok_or(HeaderError::Invalid(H_SCOPE)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            kid: required(&get, H_KID)?,
            signature: required(&get, H_SIG)?,
            body: SynBody {
                client_id: required(&get, H_CLIENT_ID)?,
                expected_lock_hash: required(&get, H_LOCK_HASH)?,
                requested_scope,
                timestamp_ms: number(&get, H_TIMESTAMP)?,
                nonce: required(&get, H_NONCE)?,
            },
        })
    }
}

impl Signed<RequestBody> {
    pub fn for_payload(
        session_id: &str,
        seq: u64,
        payload: &[u8],
        keypair: &Keypair,
    ) -> Result<Self, CryptoError> {
        Self::sign(
            RequestBody {
                session_id: session_id.to_string(),
                seq,
                payload_sha256: sha256_hex(payload),
            },
            keypair,
        )
    }

    pub fn to_headers(&self) -> Vec<(&'static str, String)> {
        vec![
            (H_PHASE, "DATA".into()),
            (H_SESSION_ID, self.body.session_id.clone()),
            (H_SEQ, self.body.seq.to_string()),
            (H_KID, self.kid.clone()),
            (H_SIG, self.signature.clone()),
        ]
    }

    /// The payload hash is recomputed from the bytes actually received.
    pub fn from_headers(
        get: impl Fn(&str) -> Option<String>,
        payload: &[u8],
    ) -> Result<Self, HeaderError> {
        phase(&get, "DATA")?;
        Ok(Self {
            kid: required(&get, H_KID)?,
            signature: required(&get, H_SIG)?,
            body: RequestBody {
                session_id: required(&get, H_SESSION_ID)?,
                seq: number(&get, H_SEQ)?,
                payload_sha256: sha256_hex(payload),
            },
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error("timestamp is outside the ±{}s window", MAX_SKEW_MS / 1000)]
    ClockSkew,
    #[error("handshake mismatch: {0}")]
    Mismatch(&'static str),
    #[error("tool definitions drifted from mcp-lock.json")]
    SchemaDrift(crate::lock::LockDiff),
    #[error("peer reset the connection: {0:?}")]
    PeerReset(RstReason),
}

impl HandshakeError {
    pub fn reason(&self) -> RstReason {
        match self {
            Self::Crypto(CryptoError::BadSignature | CryptoError::Encoding) => {
                RstReason::BadSignature
            }
            Self::Crypto(
                CryptoError::UnknownKey(_)
                | CryptoError::UnknownClient(_)
                | CryptoError::RevokedKey(_)
                | CryptoError::RetiredKey(_),
            ) => RstReason::UnknownIdentity,
            Self::Crypto(CryptoError::Random | CryptoError::Serialize) => RstReason::InternalError,
            Self::Store(StoreError::SessionUnknown) => RstReason::SessionUnknown,
            Self::Store(StoreError::Replay(_) | StoreError::NonceReused) => {
                RstReason::ReplayDetected
            }
            Self::Store(StoreError::Quarantined(_) | StoreError::UnlistedTool(_)) => {
                RstReason::ToolQuarantined
            }
            Self::Store(StoreError::ScopeDenied(_)) => RstReason::ScopeDenied,
            Self::Store(StoreError::QuotaExceeded { .. }) => RstReason::QuotaExceeded,
            Self::Store(StoreError::Backend(_)) | Self::Lock(_) => RstReason::InternalError,
            Self::ClockSkew => RstReason::ClockSkew,
            Self::Mismatch(_) => RstReason::HandshakeMismatch,
            Self::SchemaDrift(_) => RstReason::SchemaDriftRugPull,
            Self::PeerReset(reason) => *reason,
        }
    }

    /// The signed `RST` to send back for this failure.
    pub fn to_rst(
        &self,
        session_id: Option<String>,
        in_reply_to: Option<String>,
        keypair: &Keypair,
        now_ms: u64,
    ) -> Result<Rst, CryptoError> {
        Signed::sign(
            RstBody {
                session_id,
                in_reply_to,
                reason: self.reason(),
                detail: self.to_string(),
                timestamp_ms: now_ms,
            },
            keypair,
        )
    }
}

/// Client identities a shield trusts. Each key ring is bound to one client id,
/// so one client's key cannot speak for another.
#[derive(Default)]
pub struct ClientDirectory {
    clients: RwLock<HashMap<String, KeyRing>>,
}

impl ClientDirectory {
    pub fn register(&self, client_id: &str, key: PublicKey) {
        self.clients
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(client_id.to_string(), KeyRing::new(key));
    }

    /// Applies a change (rotation, revocation) to a registered client's keys.
    pub fn update(
        &self,
        client_id: &str,
        change: impl FnOnce(&mut KeyRing),
    ) -> Result<(), CryptoError> {
        let mut clients = self.clients.write().unwrap_or_else(PoisonError::into_inner);
        let ring = clients
            .get_mut(client_id)
            .ok_or_else(|| CryptoError::UnknownClient(client_id.into()))?;
        change(ring);
        Ok(())
    }

    fn verify<T: Signable>(
        &self,
        client_id: &str,
        frame: &Signed<T>,
        now_ms: u64,
    ) -> Result<(), CryptoError> {
        let clients = self.clients.read().unwrap_or_else(PoisonError::into_inner);
        let ring = clients
            .get(client_id)
            .ok_or_else(|| CryptoError::UnknownClient(client_id.into()))?;
        frame.verify(ring, now_ms)
    }
}

/// The shield's side of the protocol.
pub struct ServerGate {
    keypair: Keypair,
    store: Arc<dyn SessionStore>,
    pub clients: ClientDirectory,
    allowed_scope: BTreeSet<Scope>,
}

impl ServerGate {
    pub fn new(
        keypair: Keypair,
        store: Arc<dyn SessionStore>,
        allowed_scope: BTreeSet<Scope>,
    ) -> Self {
        Self {
            keypair,
            store,
            clients: ClientDirectory::default(),
            allowed_scope,
        }
    }

    pub fn keypair(&self) -> &Keypair {
        &self.keypair
    }

    pub fn store(&self) -> &Arc<dyn SessionStore> {
        &self.store
    }

    /// Checks that a `SYN` really comes from a registered client. Call this
    /// before doing any upstream work on its behalf; it reserves nothing.
    pub fn authenticate_syn(&self, syn: &Syn, now_ms: u64) -> Result<(), HandshakeError> {
        self.clients.verify(&syn.body.client_id, syn, now_ms)?;
        if !within_skew(syn.body.timestamp_ms, now_ms) {
            return Err(HandshakeError::ClockSkew);
        }
        Ok(())
    }

    /// `live` must be built from the upstream server's current `tools/list`.
    pub async fn accept_syn(
        &self,
        syn: &Syn,
        live: &McpLock,
        now_ms: u64,
    ) -> Result<SynAck, HandshakeError> {
        let body = &syn.body;
        if !valid_client_id(&body.client_id) {
            return Err(HandshakeError::Mismatch("invalid client id"));
        }
        if !(16..=128).contains(&body.nonce.len()) {
            return Err(HandshakeError::Mismatch("nonce length"));
        }
        self.clients.verify(&body.client_id, syn, now_ms)?;
        if !within_skew(body.timestamp_ms, now_ms) {
            return Err(HandshakeError::ClockSkew);
        }
        // Reserved only after the signature checks out, so strangers cannot
        // fill the nonce cache.
        self.store
            .reserve_nonce(&body.client_id, &body.nonce, body.timestamp_ms, now_ms)
            .await?;

        let session_id = random_hex::<16>()?;
        let server_nonce = random_hex::<16>()?;
        let granted_scope: BTreeSet<Scope> = body
            .requested_scope
            .intersection(&self.allowed_scope)
            .copied()
            .collect();
        self.store
            .put_pending(
                PendingHandshake {
                    session_id: session_id.clone(),
                    client_id: body.client_id.clone(),
                    server_nonce: server_nonce.clone(),
                    lock_hash: live.lock_hash()?,
                    tools: live.tools.keys().cloned().collect(),
                    granted_scope: granted_scope.clone(),
                    expires_ms: now_ms.saturating_add(MAX_SKEW_MS),
                },
                now_ms,
            )
            .await?;
        Ok(Signed::sign(
            SynAckBody {
                session_id,
                client_id: body.client_id.clone(),
                client_nonce: body.nonce.clone(),
                server_nonce,
                granted_scope,
                lock: live.clone(),
                timestamp_ms: now_ms,
            },
            &self.keypair,
        )?)
    }

    pub async fn accept_ack(&self, ack: &Ack, now_ms: u64) -> Result<Session, HandshakeError> {
        let body = &ack.body;
        let pending = self.store.pending(&body.session_id, now_ms).await?;
        // Verify before consuming, so a forged ACK cannot cancel a handshake.
        self.clients.verify(&pending.client_id, ack, now_ms)?;
        if !within_skew(body.timestamp_ms, now_ms) {
            return Err(HandshakeError::ClockSkew);
        }
        if body.client_id != pending.client_id {
            return Err(HandshakeError::Mismatch("client id"));
        }
        if body.server_nonce != pending.server_nonce {
            return Err(HandshakeError::Mismatch("server nonce"));
        }
        if body.accepted_lock_hash != pending.lock_hash {
            return Err(HandshakeError::Mismatch("lock hash"));
        }
        if !body.quarantined.is_subset(&pending.tools) {
            return Err(HandshakeError::Mismatch("unknown quarantined tool"));
        }
        Ok(self
            .store
            .establish(&body.session_id, body.quarantined.clone(), now_ms)
            .await?)
    }

    /// Whether an established session's client declared itself tainted.
    pub fn carried_taint(
        &self,
        frame: &Taint,
        session: &Session,
        now_ms: u64,
    ) -> Result<bool, HandshakeError> {
        self.clients.verify(&session.client_id, frame, now_ms)?;
        let body = &frame.body;
        if body.session_id != session.session_id || body.client_id != session.client_id {
            return Err(HandshakeError::Mismatch("taint is for another session"));
        }
        if !within_skew(body.timestamp_ms, now_ms) {
            return Err(HandshakeError::ClockSkew);
        }
        Ok(body.taint == TaintState::Tainted)
    }

    /// Admits one request. `tool` and `scope` come from the shield's own parse
    /// of `payload`.
    pub async fn admit(
        &self,
        proof: &RequestProof,
        payload: &[u8],
        tool: Option<&str>,
        scope: Scope,
        now_ms: u64,
    ) -> Result<Session, HandshakeError> {
        let session = self.store.session(&proof.body.session_id, now_ms).await?;
        self.clients.verify(&session.client_id, proof, now_ms)?;
        if sha256_hex(payload) != proof.body.payload_sha256 {
            return Err(HandshakeError::Mismatch("payload hash"));
        }
        Ok(self
            .store
            .admit(&proof.body.session_id, proof.body.seq, tool, scope, now_ms)
            .await?)
    }
}

/// The proxy's side: holds what it sent until the `SYN-ACK` arrives.
#[derive(Debug)]
pub struct ClientHandshake {
    syn: Syn,
    pinned: McpLock,
    mode: DriftMode,
}

/// What the proxy knows once it has accepted a `SYN-ACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSession {
    pub session_id: String,
    pub granted_scope: BTreeSet<Scope>,
    pub quarantined: BTreeSet<String>,
}

impl ClientHandshake {
    pub fn start(
        client_id: &str,
        keypair: &Keypair,
        pinned: McpLock,
        mode: DriftMode,
        requested_scope: BTreeSet<Scope>,
        now_ms: u64,
    ) -> Result<Self, HandshakeError> {
        if !valid_client_id(client_id) {
            return Err(HandshakeError::Mismatch("invalid client id"));
        }
        let syn = Signed::sign(
            SynBody {
                client_id: client_id.to_string(),
                expected_lock_hash: pinned.lock_hash()?,
                requested_scope,
                timestamp_ms: now_ms,
                nonce: random_hex::<16>()?,
            },
            keypair,
        )?;
        Ok(Self { syn, pinned, mode })
    }

    pub fn syn(&self) -> &Syn {
        &self.syn
    }

    /// Checks the `SYN-ACK` and the live tool map. On `Err`, send
    /// [`HandshakeError::to_rst`] and show the model no tools.
    pub fn on_syn_ack(
        self,
        syn_ack: &SynAck,
        server_keys: &KeyRing,
        keypair: &Keypair,
        now_ms: u64,
    ) -> Result<(Ack, ClientSession), HandshakeError> {
        self.verify_syn_ack(syn_ack, server_keys, now_ms)?;
        let quarantined = match self.pinned.evaluate(&syn_ack.body.lock, self.mode) {
            DriftVerdict::Clean => BTreeSet::new(),
            DriftVerdict::Quarantine(tools) => tools,
            DriftVerdict::Reset(diff) => return Err(HandshakeError::SchemaDrift(diff)),
        };
        self.acknowledge(syn_ack, quarantined, keypair, now_ms)
    }

    /// For audit mode: the server is authenticated exactly as above, but drift
    /// is left for the caller to report and nothing is quarantined.
    pub fn on_syn_ack_observing(
        self,
        syn_ack: &SynAck,
        server_keys: &KeyRing,
        keypair: &Keypair,
        now_ms: u64,
    ) -> Result<(Ack, ClientSession), HandshakeError> {
        self.verify_syn_ack(syn_ack, server_keys, now_ms)?;
        self.acknowledge(syn_ack, BTreeSet::new(), keypair, now_ms)
    }

    fn verify_syn_ack(
        &self,
        syn_ack: &SynAck,
        server_keys: &KeyRing,
        now_ms: u64,
    ) -> Result<(), HandshakeError> {
        let body = &syn_ack.body;
        let sent = &self.syn.body;
        syn_ack.verify(server_keys, now_ms)?;
        if !within_skew(body.timestamp_ms, now_ms) {
            return Err(HandshakeError::ClockSkew);
        }
        if body.client_nonce != sent.nonce || body.client_id != sent.client_id {
            return Err(HandshakeError::Mismatch("reply is for a different SYN"));
        }
        if !body.granted_scope.is_subset(&sent.requested_scope) {
            return Err(HandshakeError::Mismatch("server granted unrequested scope"));
        }
        Ok(())
    }

    fn acknowledge(
        self,
        syn_ack: &SynAck,
        quarantined: BTreeSet<String>,
        keypair: &Keypair,
        now_ms: u64,
    ) -> Result<(Ack, ClientSession), HandshakeError> {
        let body = &syn_ack.body;
        let ack = Signed::sign(
            AckBody {
                session_id: body.session_id.clone(),
                client_id: self.syn.body.client_id.clone(),
                server_nonce: body.server_nonce.clone(),
                accepted_lock_hash: body.lock.lock_hash()?,
                quarantined: quarantined.clone(),
                timestamp_ms: now_ms,
            },
            keypair,
        )?;
        Ok((
            ack,
            ClientSession {
                session_id: body.session_id.clone(),
                granted_scope: body.granted_scope.clone(),
                quarantined,
            },
        ))
    }
}
