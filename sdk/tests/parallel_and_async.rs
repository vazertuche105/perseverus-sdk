//! `check_transport` runs its tags in parallel, and the `…_async` calls run
//! off the caller's thread.

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use perseverus_sdk::{
    check_transport, check_transport_async, PerseverusTransport, TransportError, TransportRequest, TransportResponse,
    TransportVerdict,
};

const DELAY: Duration = Duration::from_millis(400);

/// Answers `/v1/transport/exit` after `DELAY`, with one exit per circuit tag,
/// and records how many requests were in flight at once, overall and per tag.
#[derive(Default)]
struct SlowTor {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    per_tag: Mutex<HashMap<String, usize>>,
    tag_overlap: AtomicUsize,
    calls: AtomicUsize,
}

impl PerseverusTransport for SlowTor {
    fn send(&self, r: TransportRequest) -> Result<TransportResponse, TransportError> {
        assert!(r.url.ends_with("/v1/transport/exit"), "unexpected request {}", r.url);
        self.calls.fetch_add(1, Ordering::SeqCst);
        {
            let mut t = self.per_tag.lock().unwrap();
            let n = t.entry(r.circuit.clone()).or_default();
            *n += 1;
            if *n > 1 {
                self.tag_overlap.fetch_add(1, Ordering::SeqCst);
            }
        }
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(DELAY);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        *self.per_tag.lock().unwrap().get_mut(&r.circuit).unwrap() -= 1;

        // A distinct, stable "exit" per tag: what working isolation looks like.
        let exit = format!("198.51.100.{}", r.circuit.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32)) % 250);
        Ok(TransportResponse { status: 200, headers: vec![], body: format!(r#"{{"exit_ip":"{exit}"}}"#).into_bytes() })
    }
}

#[test]
fn check_transport_runs_tags_in_parallel() {
    let t = Arc::new(SlowTor::default());
    let start = Instant::now();
    let r = check_transport("https://api.example.test".into(), t.clone(), 8).unwrap();
    let took = start.elapsed();

    assert_eq!(r.circuits_tested, 8);
    assert_eq!(r.verdict, TransportVerdict::Pass, "{}", r.summary);
    assert_eq!(t.calls.load(Ordering::SeqCst), 16);
    // One after another this is 16 × 400 ms = 6.4 s; in parallel, two
    // requests' worth (each tag's two requests stay in order).
    assert!(took < Duration::from_millis(2_500), "took {took:?}");
    assert!(t.max_in_flight.load(Ordering::SeqCst) >= 4, "max in flight {}", t.max_in_flight.load(Ordering::SeqCst));
    assert_eq!(t.tag_overlap.load(Ordering::SeqCst), 0, "a tag had two requests in flight at once");
}

#[test]
fn check_transport_caps_parallel_tags() {
    let t = Arc::new(SlowTor::default());
    let r = check_transport("https://api.example.test".into(), t.clone(), 20).unwrap();
    assert_eq!(r.circuits_tested, 20);
    assert!(t.max_in_flight.load(Ordering::SeqCst) <= 8);
}

struct Unpark(Thread);
impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[test]
fn async_call_does_not_block_the_caller() {
    let t = Arc::new(SlowTor::default());
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(check_transport_async("https://api.example.test".into(), t.clone(), 4));

    // The first poll returns at once: the work runs on the SDK's own thread.
    let start = Instant::now();
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(start.elapsed() < Duration::from_millis(100), "first poll took {:?}", start.elapsed());

    let result = loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(r) => break r,
            Poll::Pending => std::thread::park_timeout(Duration::from_secs(5)),
        }
    };
    let r = result.unwrap();
    assert_eq!((r.circuits_tested, r.verdict), (4, TransportVerdict::Pass));
}

#[test]
fn async_errors_come_back_as_errors() {
    let t = Arc::new(SlowTor::default());
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(check_transport_async("https://api.example.test".into(), t, 2)); // below the minimum of 4
    let result = loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(r) => break r,
            Poll::Pending => std::thread::park_timeout(Duration::from_secs(5)),
        }
    };
    assert!(result.is_err());
}
