//! Async versions of the SDK's calls.
//!
//! Every method that does network I/O or proving has an `…_async` twin. In
//! Kotlin they are `suspend` functions; in Swift they are `async throws`. Each
//! one runs the blocking call on a thread of its own and resumes the caller
//! when it finishes, so it is safe to call from the main thread or the main
//! actor:
//!
//! ```kotlin
//! val medusa = connectAsync(config)
//! val result = medusa.analyzeInputsAsync(inputs, options)   // in a coroutine, any dispatcher
//! ```
//!
//! ```swift
//! let medusa = try await connectAsync(config: config)
//! let result = try await medusa.analyzeInputsAsync(inputs: inputs, options: options)
//! ```
//!
//! **Cancellation.** Cancelling the coroutine or Task stops the wait, not the
//! work: the call finishes in the background and its result is dropped. That
//! keeps the wallet's state consistent. A cancelled `analyze_inputs_async`
//! still caches the grades it paid for, so running it again costs no tokens
//! for those coins.
//!
//! A custom transport's `send` is called on the SDK's worker thread, never on
//! the caller's, so blocking inside it (`runBlocking { … }` in Kotlin) is fine.

use std::sync::Arc;

use futures_channel::oneshot;

use crate::{
    AnalysisResult, AnalyzeOptions, Config, InputRef, PackInfo, PayMethod, Perseverus, PerseverusError, PerseverusTransport,
    Plan, Purchase, PurchaseState, TransportCheck,
};

/// Run `work` on a new thread and wait for it without blocking the caller.
async fn off_thread<T, F>(work: F) -> Result<T, PerseverusError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PerseverusError> + Send + 'static,
{
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("perseverus-sdk".into())
        .spawn(move || {
            // The receiver is gone if the caller was cancelled; nothing to do then.
            let _ = tx.send(work());
        })
        .map_err(|e| PerseverusError::Internal { reason: format!("couldn't start a worker thread: {e}") })?;
    rx.await.unwrap_or_else(|_| Err(PerseverusError::Internal { reason: "the SDK worker thread stopped without an answer".into() }))
}

/// Async [`Perseverus::connect`].
#[uniffi::export]
pub async fn connect_async(config: Config) -> Result<Arc<Perseverus>, PerseverusError> {
    off_thread(move || Perseverus::connect(config)).await
}

/// Async [`crate::check_transport`].
#[uniffi::export]
pub async fn check_transport_async(
    endpoint: String,
    transport: Arc<dyn PerseverusTransport>,
    circuits: u32,
) -> Result<TransportCheck, PerseverusError> {
    off_thread(move || crate::check_transport(endpoint, transport, circuits)).await
}

#[uniffi::export]
impl Perseverus {
    /// Async [`Perseverus::current_month`].
    pub async fn current_month_async(self: Arc<Self>) -> Result<u32, PerseverusError> {
        off_thread(move || self.current_month()).await
    }

    /// Async [`Perseverus::token_balance`].
    pub async fn token_balance_async(self: Arc<Self>) -> Result<u32, PerseverusError> {
        off_thread(move || self.token_balance()).await
    }

    /// Async [`Perseverus::list_packs`].
    pub async fn list_packs_async(self: Arc<Self>) -> Result<Vec<PackInfo>, PerseverusError> {
        off_thread(move || self.list_packs()).await
    }

    /// Async [`Perseverus::buy_tokens`].
    pub async fn buy_tokens_async(self: Arc<Self>, method: PayMethod, plan: Plan) -> Result<Purchase, PerseverusError> {
        off_thread(move || self.buy_tokens(method, plan)).await
    }

    /// Async [`Perseverus::add_purchase`].
    pub async fn add_purchase_async(self: Arc<Self>, purchase_id: String, plan: Plan) -> Result<(), PerseverusError> {
        off_thread(move || self.add_purchase(purchase_id, plan)).await
    }

    /// Async [`Perseverus::pending_purchases`].
    pub async fn pending_purchases_async(self: Arc<Self>) -> Result<Vec<String>, PerseverusError> {
        off_thread(move || self.pending_purchases()).await
    }

    /// Async [`Perseverus::purchase_status`].
    pub async fn purchase_status_async(self: Arc<Self>, purchase_id: String) -> Result<PurchaseState, PerseverusError> {
        off_thread(move || self.purchase_status(purchase_id)).await
    }

    /// Async [`Perseverus::redeem`].
    pub async fn redeem_async(self: Arc<Self>, purchase_id: String) -> Result<Vec<PackInfo>, PerseverusError> {
        off_thread(move || self.redeem(purchase_id)).await
    }

    /// Async [`Perseverus::import_pack`].
    pub async fn import_pack_async(
        self: Arc<Self>,
        blob: Vec<u8>,
        method: String,
        spent: Option<Vec<bool>>,
    ) -> Result<PackInfo, PerseverusError> {
        off_thread(move || self.import_pack(blob, method, spent)).await
    }

    /// Async [`Perseverus::forget_cached_grades`].
    pub async fn forget_cached_grades_async(self: Arc<Self>) -> Result<(), PerseverusError> {
        off_thread(move || self.forget_cached_grades()).await
    }

    /// Async [`Perseverus::analyze_inputs`].
    pub async fn analyze_inputs_async(
        self: Arc<Self>,
        inputs: Vec<InputRef>,
        options: AnalyzeOptions,
    ) -> Result<AnalysisResult, PerseverusError> {
        off_thread(move || self.analyze_inputs(inputs, options)).await
    }
}
