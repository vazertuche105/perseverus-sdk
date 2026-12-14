//! # perseverus-sdk
//!
//! Wallet SDK for BTC Medusa / Perseverus: buy anonymous token packs, then
//! learn the privacy exposure of the inputs a transaction is about to spend —
//! without telling the server which inputs they are.
//!
//! Exposed to Kotlin and Swift through UniFFI. The plain methods are
//! **blocking** (they do network I/O and, for `analyze_inputs`, ~0.5–1 s of
//! Groth16 proving per matched funding transaction), so call them off the
//! main thread (`Dispatchers.IO` on Android). Each one also has an `…_async`
//! twin (Kotlin `suspend`, Swift `async`) that does that for you; see
//! [`asynchronous`].
//!
//! ```kotlin
//! val medusa = Perseverus.connect(Config(
//!     endpoint = "http://medusa…onion",
//!     dataDir = context.filesDir.path,
//!     transport = Transport.Tor(socksProxy = null),   // socks5h://127.0.0.1:9050
//!     expectedServerPubkey = null,
//!     provingKeyPath = bundledPkPath,                // pk.bin shipped with the app
//! ))
//! val p = medusa.buyTokens(PayMethod.LIGHTNING, Plan.ONETIME)   // show p.paymentRequest
//! if (medusa.purchaseStatus(p.purchaseId) == PurchaseState.PAID) medusa.redeem(p.purchaseId)
//! val result = medusa.analyzeInputs(inputs, AnalyzeOptions(decoysPerInput = 8u, chainTip = tip))
//! ```

uniffi::setup_scaffolding!();

pub mod analyze;
pub mod asynchronous;
pub mod check;
pub mod error;
pub mod net;
pub mod report;
pub mod store;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ark_ec::CurveGroup;
use ark_ed_on_bn254::EdwardsProjective;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use perseverus_client_native::issuance_client::V1Credential;
use perseverus_client_native::{transport, IssuanceClient, QueryClient, SpendClient};
use perseverus_core::poseidon::{poseidon_config, poseidon_hash_many, PoseidonField};
use rand::rngs::OsRng;
use serde::Deserialize;

pub use analyze::{AnalysisResult, AnalyzeOptions, MIN_DECOYS_PER_INPUT};

/// The fewest decoys per input `analyze_inputs` accepts (8 is recommended).
#[uniffi::export]
pub fn min_decoys_per_input() -> u32 {
    MIN_DECOYS_PER_INPUT
}
pub use error::PerseverusError;
pub use net::{Header, PerseverusTransport, TransportError, TransportRequest, TransportResponse};
pub use asynchronous::{check_transport_async, connect_async};
pub use check::{check_transport, CircuitExits, TransportCheck, TransportVerdict};
use net::{Circuit, Net};
pub use report::{Finding, InputRef, PrivacyReport, Recommendation, ReportError, ReportStatus, Severity, SeverityCounts};
pub use store::PackInfo;

use store::{Store, StoredPurchase};

/// Tokens in a standard pack (matches the server's payment routes).
const PACK_SIZE: u32 = 100;
const HTTP_TIMEOUT: Duration = Duration::from_secs(180);
const PK_CACHE_FILE: &str = "perseverus-circuit-pk.bin";

// ─── Configuration ───────────────────────────────────────────────────

#[derive(Clone, uniffi::Enum)]
pub enum Transport {
    /// Route everything through a Tor SOCKS proxy (fails closed if Tor is
    /// down). `socks_proxy` defaults to `socks5h://127.0.0.1:9050`.
    Tor { socks_proxy: Option<String> },
    /// Clearnet, for a server running on this machine only (`localhost`,
    /// `127.0.0.0/8`, `::1`). `connect` refuses it for any other endpoint,
    /// because the server would see the user's IP address.
    Direct,
    /// The wallet sends every request itself, e.g. over its own Tor client.
    /// The SDK then never opens a network connection of its own. See
    /// [`PerseverusTransport`] for the rules the transport must follow.
    Custom { transport: Arc<dyn PerseverusTransport> },
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Tor { socks_proxy } => f.debug_struct("Tor").field("socks_proxy", socks_proxy).finish(),
            Transport::Direct => f.write_str("Direct"),
            Transport::Custom { .. } => f.write_str("Custom"),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Config {
    /// Server base URL, e.g. the `.onion` service (prod) or a dev host.
    pub endpoint: String,
    /// Directory where the SDK keeps token packs and the cached proving key.
    /// Back it up with the wallet: losing it loses the tokens.
    pub data_dir: String,
    pub transport: Transport,
    /// Optional pinned OPRF public key (hex). If set, `connect` refuses a
    /// server presenting a different key.
    pub expected_server_pubkey: Option<String>,
    /// Path to the Groth16 proving key (`pk.bin`, ~4 MB) shipped with the app.
    /// Wallets should bundle it, as Sparrow does: production servers don't
    /// serve it, and a key downloaded from the server could be swapped by a
    /// malicious server. If `None`, the SDK falls back to `GET /circuit/pk`
    /// and caches the result in `data_dir`.
    pub proving_key_path: Option<String>,
}

// ─── Purchases ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PayMethod {
    Lightning,
    Card,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Plan {
    /// One token (Lightning only).
    Trial,
    /// One 100-token pack, valid through the end of next month.
    Onetime,
    /// Card subscription; one 100-token pack per month.
    Monthly,
    /// Card, paid once: 13 monthly packs (the rest of this month plus the next 12).
    Yearly,
    /// Lightning, for integration testing: one 100-token pack at a token
    /// price. Only test servers sell it; elsewhere `buyTokens` fails with
    /// `Server` 403 `plan_unavailable`.
    Dev,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Purchase {
    /// Bearer credential for claiming the pack. The SDK also stores it.
    pub purchase_id: String,
    pub method: PayMethod,
    pub plan: Plan,
    /// Packs this purchase redeems (13 for `Yearly`, otherwise 1).
    pub packs: u32,
    /// Total tokens across those packs.
    pub tokens: u32,
    /// BOLT11 invoice (Lightning) or checkout URL (Card).
    pub payment_request: String,
    pub amount_sat: Option<u64>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PurchaseState {
    Pending,
    Paid,
    Redeemed,
    Expired,
}

// ─── The SDK object ──────────────────────────────────────────────────

#[derive(uniffi::Object)]
pub struct Perseverus {
    base_url: String,
    data_dir: PathBuf,
    proving_key_path: Option<String>,
    server_pubkey: EdwardsProjective,
    store: Store,
    net: Net,
    query: QueryClient,
    spend: Mutex<Option<SpendClient>>,
}

#[uniffi::export]
impl Perseverus {
    /// Configure transport, open local storage and fetch (and optionally pin)
    /// the server's OPRF public key.
    #[uniffi::constructor]
    pub fn connect(config: Config) -> Result<Arc<Self>, PerseverusError> {
        let base_url = config.endpoint.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(PerseverusError::InvalidArgument { reason: "endpoint is empty".into() });
        }
        check_endpoint(&base_url, &config.transport)?;
        let net = match &config.transport {
            Transport::Direct => {
                transport::configure("DIRECT", None).map_err(|m| PerseverusError::InvalidArgument { reason: m })?;
                Net::builtin(&base_url, HTTP_TIMEOUT)
            }
            Transport::Tor { socks_proxy } => {
                transport::configure("TOR", socks_proxy.as_deref()).map_err(|m| PerseverusError::InvalidArgument { reason: m })?;
                Net::builtin(&base_url, HTTP_TIMEOUT)
            }
            Transport::Custom { transport } => Net::custom(&base_url, transport.clone(), HTTP_TIMEOUT),
        };

        let data_dir = PathBuf::from(&config.data_dir);
        let store = Store::open(&data_dir)?;
        let query = QueryClient::new(&base_url).with_v1().with_http(net.http(Circuit::Query)?);
        let meta: Meta = net.get_json(Circuit::Query, "/v1/meta")?;
        if !meta.api_version.starts_with("1.") {
            return Err(PerseverusError::Unsupported { reason: format!("server API {} is not 1.x", meta.api_version) });
        }
        if version_lt(env!("CARGO_PKG_VERSION"), &meta.min_client_version) {
            return Err(PerseverusError::Unsupported {
                reason: format!("this SDK ({}) is older than the server's minimum ({}); update it", env!("CARGO_PKG_VERSION"), meta.min_client_version),
            });
        }
        if let Some(c) = &meta.circuit {
            if c.version != CIRCUIT_VERSION {
                return Err(PerseverusError::Unsupported {
                    reason: format!(
                        "the server runs spend circuit {}, this SDK is built for {CIRCUIT_VERSION}; \
                         use the SDK release (and pk.bin) for {}",
                        c.version, c.version
                    ),
                });
            }
        }
        let server_pubkey = parse_point_hex(&meta.server_pubkey_hex)
            .ok_or_else(|| PerseverusError::Verification { reason: "server sent an invalid OPRF public key".into() })?;

        if let Some(expected) = config.expected_server_pubkey {
            let got = point_hex(&server_pubkey);
            if !got.eq_ignore_ascii_case(expected.trim()) {
                return Err(PerseverusError::Verification {
                    reason: format!("server pubkey {got} does not match pinned {expected}"),
                });
            }
        }

        Ok(Arc::new(Self {
            base_url,
            data_dir,
            proving_key_path: config.proving_key_path,
            server_pubkey,
            store,
            net,
            query,
            spend: Mutex::new(None),
        }))
    }

    /// The server's OPRF public key (hex), for pinning on first use.
    pub fn server_pubkey(&self) -> String {
        point_hex(&self.server_pubkey)
    }

    /// Current server epoch month (YYYYMM).
    pub fn current_month(&self) -> Result<u32, PerseverusError> {
        let m: Meta = self.net.get_json(Circuit::Query, "/v1/meta")?;
        Ok(m.current_month)
    }

    /// Unspent tokens in currently active packs. Local; no network call
    /// except fetching the current month.
    pub fn token_balance(&self) -> Result<u32, PerseverusError> {
        self.store.balance(self.current_month()?)
    }

    pub fn list_packs(&self) -> Result<Vec<PackInfo>, PerseverusError> {
        self.store.packs(self.current_month()?)
    }

    /// Start a purchase. Show `payment_request` to the user (BOLT11 as a QR
    /// code, or open the checkout URL), then poll `purchase_status`.
    ///
    /// Lightning: `Trial` (1 token) or `Onetime` (100). Card: `Onetime`,
    /// `Monthly` or `Yearly` (13 packs). The server sets the price.
    pub fn buy_tokens(&self, method: PayMethod, plan: Plan) -> Result<Purchase, PerseverusError> {
        #[derive(Deserialize)]
        struct Payment {
            kind: String,
            bolt11: Option<String>,
            amount_sat: Option<u64>,
            checkout_url: Option<String>,
        }
        #[derive(Deserialize)]
        struct V1Purchase {
            purchase_id: String,
            packs: u32,
            tokens: u32,
            expires_at: u64,
            payment: Payment,
        }
        // Its own circuit, never the query circuit: a purchase (and for a
        // card, the payer) must not be linkable to the filters this wallet
        // downloads. Status polls for this purchase reuse the same circuit.
        let tag = self.net.new_purchase_tag();
        let http = self.net.http(Circuit::Named(&tag))?;
        let p: V1Purchase = self.net.post_json_with(
            &http,
            "/v1/tokens/purchase",
            &serde_json::json!({ "method": method_str(method), "plan": plan_str(plan) }),
        )?;
        // The circuit the purchase finally went over (a custom transport may
        // have moved to a new one after `tor_required`).
        self.net.remember_purchase(&p.purchase_id, http.circuit().unwrap_or(tag));
        let payment_request = match p.payment.kind.as_str() {
            "lightning" => p.payment.bolt11,
            _ => p.payment.checkout_url,
        }
        .ok_or_else(|| PerseverusError::Internal { reason: "purchase response has no payment request".into() })?;
        let purchase = Purchase {
            purchase_id: p.purchase_id,
            method,
            plan,
            packs: p.packs,
            tokens: p.tokens,
            payment_request,
            amount_sat: p.payment.amount_sat,
            expires_at: Some(p.expires_at),
        };
        self.store.add_pending_purchase(StoredPurchase {
            purchase_id: purchase.purchase_id.clone(),
            method: method_str(method).into(),
            plan: plan_str(plan).into(),
            tokens: purchase.tokens,
            created_at: now(),
        })?;
        Ok(purchase)
    }

    /// Track a purchase that was started elsewhere (another device, or a
    /// checkout opened outside the app) so it can be polled and redeemed here.
    /// `purchase_id` is the bearer id from `POST /v1/tokens/purchase`.
    pub fn add_purchase(&self, purchase_id: String, plan: Plan) -> Result<(), PerseverusError> {
        let method = if purchase_id.starts_with("ln_") {
            PayMethod::Lightning
        } else if purchase_id.starts_with("card_") {
            PayMethod::Card
        } else {
            return Err(PerseverusError::InvalidArgument { reason: "purchase_id must start with ln_ or card_".into() });
        };
        let tokens = match plan {
            Plan::Trial => 1,
            Plan::Yearly => 13 * PACK_SIZE,
            _ => PACK_SIZE,
        };
        self.store.add_pending_purchase(StoredPurchase {
            purchase_id,
            method: method_str(method).into(),
            plan: plan_str(plan).into(),
            tokens,
            created_at: now(),
        })
    }

    /// Purchases started but not yet redeemed (survive app restarts).
    pub fn pending_purchases(&self) -> Result<Vec<String>, PerseverusError> {
        Ok(self.store.pending_purchases()?.into_iter().map(|p| p.purchase_id).collect())
    }

    /// Poll while the user pays: `Paid` means ready to `redeem`.
    pub fn purchase_status(&self, purchase_id: String) -> Result<PurchaseState, PerseverusError> {
        #[derive(Deserialize)]
        struct S {
            state: String,
        }
        let http = self.net.http(Circuit::Named(&self.net.purchase_tag(&purchase_id)))?;
        let s: S = self.net.get_json_with(&http, &format!("/v1/tokens/purchase/{purchase_id}/status"))?;
        if let Some(c) = http.circuit() {
            self.net.remember_purchase(&purchase_id, c);
        }
        Ok(match s.state.as_str() {
            "paid" => PurchaseState::Paid,
            "redeemed" => PurchaseState::Redeemed,
            "expired" => PurchaseState::Expired,
            _ => PurchaseState::Pending,
        })
    }

    /// Claim a paid purchase: blind fresh tokens, have the server sign them,
    /// unblind, and store the pack(s) locally. Returns one `PackInfo` per pack
    /// (13 for a yearly plan). The claim goes over an isolated Tor circuit.
    pub fn redeem(&self, purchase_id: String) -> Result<Vec<PackInfo>, PerseverusError> {
        let p = self.pending(&purchase_id)?;
        let month = self.current_month()?;
        // (expiration_month, start_month) per pack. One pack is valid through
        // the end of next month. Yearly: a bridge pack for the rest of this
        // month and the next, then one pack per calendar month for 12 months
        // (the same schedule Sparrow uses).
        let schedule: Vec<(u32, u32)> = if p.plan == "yearly" {
            let mut v = vec![(add_months(month, 1), month)];
            for k in 1..=12 {
                let m = add_months(month, 1 + k);
                v.push((m, m));
            }
            v
        } else {
            vec![(add_months(month, 1), month)]
        };
        let per_pack = (p.tokens as usize / schedule.len()).max(1);
        let issuance = IssuanceClient::new(&self.base_url, self.server_pubkey)
            .with_v1()
            .with_http(self.net.http(Circuit::Fresh("issuance"))?);
        let issued = issuance.redeem_v1(per_pack, &schedule, V1Credential::PurchaseId(&purchase_id), &mut OsRng)?;

        // Store first: the packs are already signed, so nothing after this
        // point may lose them.
        let mut infos = Vec::with_capacity(issued.len());
        for pack in &issued {
            infos.push(self.store.add_pack(pack, &p.method, now())?);
        }
        self.store.remove_pending_purchase(&purchase_id)?;
        self.net.forget_purchase(&purchase_id);

        // Card packs publish an attribution entry (chargeback handling), each
        // over its own isolated circuit, as Sparrow does. A failure here
        // doesn't affect the tokens: the pack's one-time board ticket is kept
        // and the publish is retried on the next redemption.
        self.retry_unpublished_board(&issuance);
        if p.method == "card" {
            for pack in &issued {
                self.publish_or_keep(&issuance, pack);
            }
        }
        let month_now = month;
        for i in &mut infos {
            i.active = i.start_month <= month_now && month_now <= i.expiration_month;
        }
        Ok(infos)
    }

    /// Import a pack blob issued elsewhere (e.g. migrated from Sparrow, or
    /// restored from a backup). The blob format is shared with Sparrow.
    ///
    /// `spent` is the per-token used bitmap if the source wallet tracked one
    /// (Sparrow does); tokens marked spent there are never re-used here.
    pub fn import_pack(&self, blob: Vec<u8>, method: String, spent: Option<Vec<bool>>) -> Result<PackInfo, PerseverusError> {
        let issued = perseverus_client_native::pack_blob::deserialize_issued_pack(&blob)
            .map_err(|m| PerseverusError::InvalidArgument { reason: m })?;
        let mut info = self.store.add_pack(&issued, &method, now())?;
        if let Some(spent) = spent {
            info.remaining = self.store.mark_spent(issued.pack_id, &spent)?;
        }
        let month = self.current_month()?;
        info.active = issued.start_month <= month && month <= issued.expiration_month;
        Ok(info)
    }

    /// Forget the grades cached on this device. The next analysis of those
    /// coins looks them up again (and spends tokens). Normally never needed:
    /// cached grades are what keep repeat analyses from revealing which block
    /// a coin is in.
    pub fn forget_cached_grades(&self) -> Result<(), PerseverusError> {
        self.store.forget_grades()
    }

    /// Analyse the inputs of a transaction before broadcast.
    ///
    /// Coins already graded on this device are answered locally, with no
    /// request and no token spent (`token_spent` is false on those reports).
    /// Spends one token per distinct funding transaction that is found in the
    /// filters. Inputs that are ungraded (excluded by skip rules) or not
    /// covered (no filter yet) cost nothing. Fails with `InsufficientTokens`
    /// before spending anything if the balance is too low.
    pub fn analyze_inputs(&self, inputs: Vec<InputRef>, options: AnalyzeOptions) -> Result<AnalysisResult, PerseverusError> {
        analyze::validate_options(&options)?; // before any network use
        let month = self.current_month()?;
        // Each coin's filter request and spend get their own fresh circuit;
        // the shared query circuit only fetches the codebook.
        let make_filters = || -> Result<QueryClient, PerseverusError> {
            Ok(QueryClient::new(&self.base_url).with_v1().with_http(self.net.http(Circuit::Fresh("filters"))?))
        };
        let make_spend = |purpose: &'static str| self.spend_client(purpose);
        let ctx = analyze::Ctx { query: &self.query, filters: &make_filters, spend: &make_spend, store: &self.store, current_month: month };
        analyze::analyze(&ctx, inputs, &options)
    }
}

impl Perseverus {
    fn publish_or_keep(&self, issuance: &IssuanceClient, pack: &perseverus_core::issuance::IssuedPack) {
        let tag = poseidon_hash_many(&poseidon_config(), &[PoseidonField::from(pack.pack_id)]);
        if let Err(e) = issuance.publish_board_entry(pack, tag) {
            perseverus_client_native::debug_log!("[perseverus] board publish failed (tokens unaffected, will retry): {e}");
            if let Some(t) = issuance.board_ticket(pack.pack_id) {
                let _ = self.store.save_unpublished_board(pack.pack_id, &t);
            }
        }
    }

    /// Retry board publishes that failed earlier. Entries already on the
    /// board succeed as a no-op; a refused ticket (expired or used) is dropped.
    fn retry_unpublished_board(&self, issuance: &IssuanceClient) {
        let Ok(waiting) = self.store.unpublished_board() else { return };
        for (pack, ticket) in waiting {
            issuance.set_board_ticket(pack.pack_id, ticket);
            let tag = poseidon_hash_many(&poseidon_config(), &[PoseidonField::from(pack.pack_id)]);
            match issuance.publish_board_entry(&pack, tag) {
                Ok(_) => {
                    let _ = self.store.forget_unpublished_board(pack.pack_id);
                }
                Err(perseverus_client_native::issuance_client::IssuanceClientError::ServerStatus { status, .. })
                    if (400..500).contains(&status) =>
                {
                    let _ = self.store.forget_unpublished_board(pack.pack_id);
                }
                Err(_) => {} // network: keep for next time
            }
        }
    }

    fn pending(&self, purchase_id: &str) -> Result<StoredPurchase, PerseverusError> {
        self.store
            .pending_purchases()?
            .into_iter()
            .find(|p| p.purchase_id == purchase_id)
            .ok_or_else(|| PerseverusError::InvalidArgument { reason: format!("unknown purchase {purchase_id}") })
    }

    /// Spend client with the proving key cached on disk, using a fresh
    /// isolated circuit for every analysis.
    /// The spend client on a fresh circuit tagged `purpose`.
    fn spend_client(&self, purpose: &'static str) -> Result<SpendClient, PerseverusError> {
        let mut guard = self.spend.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let sc = match &self.proving_key_path {
                Some(path) => {
                    let bytes = std::fs::read(path).map_err(|e| PerseverusError::InvalidArgument {
                        reason: format!("proving key {path}: {e}"),
                    })?;
                    let pk = ark_groth16::ProvingKey::<ark_bn254::Bn254>::deserialize_compressed(&bytes[..])
                        .map_err(|e| PerseverusError::InvalidArgument { reason: format!("proving key {path} is not a valid pk.bin: {e}") })?;
                    SpendClient::new(&self.base_url, pk, self.server_pubkey).with_v1()
                }
                None => {
                    let http = self.net.http(Circuit::Query)?;
                    SpendClient::bootstrap_with_cache(&self.base_url, self.server_pubkey, http, &self.data_dir.join(PK_CACHE_FILE))?
                        .with_v1()
                }
            };
            *guard = Some(sc);
        }
        Ok(guard.as_ref().unwrap().clone().with_http(self.net.http(Circuit::Fresh(purpose))?))
    }
}

/// The subset of `GET /v1/meta` the SDK uses.
#[derive(Deserialize)]
struct Meta {
    api_version: String,
    min_client_version: String,
    server_pubkey_hex: String,
    current_month: u32,
    #[serde(default)]
    circuit: Option<CircuitMeta>,
}

#[derive(Deserialize)]
struct CircuitMeta {
    version: String,
}

/// The spend circuit this SDK proves for. A server on another circuit can't
/// verify this SDK's proofs (nor sign tokens it can use), so `connect` says
/// so up front instead of every spend failing later.
pub(crate) const CIRCUIT_VERSION: &str = "v11";

fn parse_point_hex(h: &str) -> Option<EdwardsProjective> {
    let b = hex::decode(h).ok()?;
    ark_ed_on_bn254::EdwardsAffine::deserialize_compressed(&b[..]).ok().map(Into::into)
}

/// `a < b` for dotted numeric versions ("0.1.0" < "0.2").
fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| v.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    let (mut x, mut y) = (parse(a), parse(b));
    let n = x.len().max(y.len());
    x.resize(n, 0);
    y.resize(n, 0);
    x < y
}

fn point_hex(p: &EdwardsProjective) -> String {
    let mut buf = Vec::new();
    p.into_affine().serialize_compressed(&mut buf).expect("point serializes");
    hex::encode(buf)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Add `n` months to a YYYYMM value with year rollover.
pub(crate) fn add_months(yyyymm: u32, n: u32) -> u32 {
    let total = (yyyymm / 100) * 12 + (yyyymm % 100).saturating_sub(1) + n;
    (total / 12) * 100 + total % 12 + 1
}

fn method_str(m: PayMethod) -> &'static str {
    match m {
        PayMethod::Lightning => "lightning",
        PayMethod::Card => "card",
    }
}

fn plan_str(p: Plan) -> &'static str {
    match p {
        Plan::Trial => "trial",
        Plan::Onetime => "onetime",
        Plan::Monthly => "monthly",
        Plan::Yearly => "yearly",
        Plan::Dev => "dev",
    }
}

#[cfg(test)]
mod tests {
    use super::add_months;

    #[test]
    fn version_compare() {
        use super::version_lt;
        assert!(version_lt("0.1.0", "0.2.0"));
        assert!(version_lt("0.9", "0.10.0"));
        assert!(!version_lt("0.1.0", "0.1"));
        assert!(!version_lt("1.0.0", "0.9.9"));
    }

    #[test]
    fn month_rollover() {
        assert_eq!(add_months(202610, 1), 202611);
        assert_eq!(add_months(202612, 1), 202701);
        assert_eq!(add_months(202611, 3), 202702);
    }
}

/// True if `endpoint` is a URL whose host is this machine: `localhost`, an
/// IPv4 loopback address (127.0.0.0/8) or `::1`.
pub(crate) fn is_loopback_endpoint(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else { return false };
    let Some(host) = url.host_str() else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Refuse endpoints that would leak the user's IP address or the content of
/// their requests:
///
/// | endpoint                 | Direct  | Tor / Custom        |
/// |--------------------------|---------|---------------------|
/// | this machine (localhost) | allowed | allowed             |
/// | `.onion`                 | refused | allowed (http or https) |
/// | anything else (clearnet) | refused | `https://` only     |
///
/// Over clearnet the request leaves Tor at an exit relay run by a stranger;
/// without HTTPS that relay could read every request.
pub(crate) fn check_endpoint(endpoint: &str, transport: &Transport) -> Result<(), PerseverusError> {
    let bad = |reason: String| Err(PerseverusError::InvalidArgument { reason });
    let Ok(url) = reqwest::Url::parse(endpoint) else { return bad(format!("endpoint {endpoint:?} is not a URL")) };
    if url.scheme() != "http" && url.scheme() != "https" {
        return bad(format!("endpoint must start with https:// or http://, not {}://", url.scheme()));
    }
    if is_loopback_endpoint(endpoint) {
        return Ok(());
    }
    if matches!(transport, Transport::Direct) {
        return bad("Transport.Direct is only allowed for a server on this machine (localhost); \
                    anything else would show the server your IP address. \
                    Use Transport.Tor or Transport.Custom"
            .into());
    }
    let onion = url.host_str().is_some_and(|h| h.to_ascii_lowercase().ends_with(".onion"));
    if !onion && url.scheme() != "https" {
        return bad("a clearnet endpoint must use https://: without it, the Tor exit relay could read every request".into());
    }
    Ok(())
}

#[cfg(test)]
mod endpoint_tests {
    use super::is_loopback_endpoint as l;

    #[test]
    fn only_this_machine_is_loopback() {
        for ok in ["http://localhost:3030", "http://LOCALHOST", "http://127.0.0.1:3030/", "http://127.8.9.10", "http://[::1]:3030"] {
            assert!(l(ok), "{ok}");
        }
        for bad in [
            "http://178.105.65.132:3030",
            "http://medusayl5rrmgnekpabcduw7onhvdowmfart2mulq3b64chgzng52had.onion",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://192.168.1.10:3030",
            "http://10.0.0.2",
            "not a url",
            "",
        ] {
            assert!(!l(bad), "{bad}");
        }
    }
}
