# `Send` for the client engines and the facade

Branch `ctsend`, 2026-12-04. No protocol fact was needed; no `primarysource` document was read for this change.

## Goal and result

`tls::Client<A>` and every engine under it can be moved to another thread. `tests/send.rs` asserts it at compile time
(`fn assert_send<T: Send>() {}`, one call per public type) for the facade, `tls12::{Client, Handshake}`,
`tls13::{Client, Handshake}`, `dtls::Client`, `tls::Config` and its builder, the record senders and receivers (TLS 1.2,
TLS 1.3, DTLS), the three signers, `MemorySessionStore`, `CookieGenerator` and the server configuration types. `A`
is the caller's `Authenticator`: the client is `Send` exactly when it is.

**Not done (owner decision, ROADMAP row `send::the_server_engines_are_send`):** `tls12_server::{Server, ServerHandshake}`,
`dtls_server::Server`, `tls13_server::{Server, ServerHandshake}` and the two shared caches `SessionCache12` and
`TicketLedger`. The caches are cheap-to-clone handles over `Rc<RefCell<VecDeque<..>>>`, shared by every connection of one
server through `&self` methods. Sharing across threads needs a lock; the `no_std` core has none (`std::sync::Mutex` is
`std`; a spin lock needs `UnsafeCell`, i.e. `unsafe`, which the core forbids). The remedy that fits is the one taken below
for the session store: a trait the caller implements over a lock of its choosing (`tlskit-io` would supply the `Mutex`
version). It changes the signature of `SessionCache12::new` and `TicketLedger::new`, so it was left for a decision.

## What blocked it

Found by writing the assertions first and reading the compiler's chain of "required because it appears within".

| Blocker | Where | Fix |
|---|---|---|
| `Box<dyn Random>` (both `tls::Random` and `tls12::Random`) | every constructor that takes the caller's randomness: `tls::Client::{new, new_at}`, `tls12::{Client, Handshake}`, `dtls::Client`, `dtls_server::Server`, `signer::RsaPssSigner`, `tls::FailClosedRandom` | `Box<dyn Random + Send>` |
| `Box<dyn Entropy>` | `Tls12Sender::set_entropy`, `DtlsSender::set_entropy` | `Box<dyn Entropy + Send>` |
| `Box<dyn Signer>` | `tls12_server::Credential::{signer, ecdhe}` | `Box<dyn Signer + Send>` |
| `Rc<Cell<bool>>`, the "random source failed" flag shared by `FailClosedRandom` and `RandomFailure` | `tls.rs` | `Arc<AtomicBool>` (relaxed ordering: one flag, no data published through it) |
| `Rc<RefCell<dyn SessionStore>>` in `SessionStoreHandle` | `tls.rs`, held by `Config` and by the client | `Arc<dyn SharedSessionStore>`, see below |
| `Rc<RefCell<Box<dyn Random>>>` shared by the TLS 1.2 handshake and the record sender (one source for the CBC explicit IVs) | `tls12_cbc::share` | removed: the client lends its engine's source to the sender for each record (`Tls12Sender::write_with_entropy`, `tls12_cbc::Lent`); the draws happen in the same order as before |

## API breaks (all compile-time, none silent)

1. The boxed trait objects above need `+ Send`. A caller who passes `Box::new(x)` with `x: Send` changes nothing; a caller
   whose source holds an `Rc` or a `RefCell` shared through an `Rc` must change it (tests: `Rc<RefCell<Vec<..>>>` logs
   became `Arc<Mutex<..>>`). `&mut dyn Random` parameters are untouched. Alternatives considered: a `Send` supertrait on
   `Random`, `Entropy` and `Signer` (fewer signatures change, but every implementor must be `Send` even when it is never
   boxed or moved); chosen against.
2. `tls::SessionStoreHandle::{new, shared}` take a `SharedSessionStore` (`new(impl SharedSessionStore + 'static)`,
   `shared(Arc<dyn SharedSessionStore>)`) instead of a `SessionStore` and an `Rc<RefCell<dyn SessionStore>>`.
   `SharedSessionStore: Send + Sync` has one method, `with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool`,
   which runs `f` under the caller's lock or returns `false` when the store is busy (a `try_lock`). Behaviour is as before:
   a busy store fails `Client::new_at` and is skipped by `handle_input`, which keeps the ticket for a later call.
   `tlskit_io::store::LockedStore<S>` is the `Mutex` implementation; `tests/common::Locked` is the test one.
3. `tls::RandomFailure` and `FailClosedRandom` are now `Send` and `Sync`; nothing else about them changed.

`Tls12Sender::write_with_entropy` is `pub(crate)`; `Tls12Sender::set_entropy` stays public for callers that drive the
record layer themselves.

## Evidence

* `tests/send.rs`: the compile-time assertions, and `send_connections_run_on_another_thread`, which builds a TLS 1.3
  facade client, moves it into `std::thread::spawn` and drives it there. Failure shown (2026-12-04): before the fixes the same file did not compile, with `Rc<Cell<bool>>`, `Rc<RefCell<dyn
  SessionStore>>`, `dyn Random`, `dyn Entropy`, `Rc<RefCell<VecDeque<..>>>` named as the types that cannot be sent; a mutation that
  drops `+ Send` from one field only broke the build elsewhere, so it is not claimed.
* Every existing test passes against the changed signatures (the facade, resumption, CBC, DTLS, no-leak and RDP suites).
  The order in which the TLS 1.2 client draws randomness did not change (`tests/tls12_cbc.rs`, `tests/tls12.rs` scripted
  sources).
* `Config` is now `Send + Sync` as a by-product (`Arc` and `Sync` store); it was neither.

## Not checked

* A target without atomics (`target_has_atomic = "ptr"` false) cannot build `alloc::sync::Arc`; the CI target
  `x86_64-unknown-none` has them. The crate declares no such target.
* No data race can be shown by a compile-time assertion: `Send` here is the compiler's, over safe code only.
