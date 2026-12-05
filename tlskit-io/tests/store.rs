//! `LockedStore`: the `Mutex` implementation of the facade's `SharedSessionStore`.

use std::sync::Arc;

use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::SharedSessionStore;
use tlskit_io::store::LockedStore;

fn store() -> Arc<LockedStore<MemorySessionStore>> {
    LockedStore::new(MemorySessionStore::new(4, Policy12::default()))
}

/// The facade reaches the store only through `with`: it runs the closure once under the lock and says so, and it
/// refuses (without running the closure) while the caller holds the lock, which the facade treats as "busy".
#[test]
fn a_busy_store_is_not_waited_for_and_a_free_one_runs_the_closure_once() {
    let s = store();
    let mut ran = 0;
    assert!(s.with(&mut |st| {
        ran += 1;
        assert!(st.get12("a.test", 0).is_none());
    }));
    assert_eq!(ran, 1);
    let held = s.lock();
    let mut ran_while_held = 0;
    assert!(!s.with(&mut |_| ran_while_held += 1));
    assert_eq!(ran_while_held, 0);
    drop(held);
    assert!(s.with(&mut |_| ran += 1));
    assert_eq!(ran, 2);
}

/// A panic while the lock was held does not lock the store out for good: a missing ticket is a full handshake.
#[test]
fn a_poisoned_store_is_still_usable() {
    let s = store();
    let s2 = s.clone();
    let _ = std::thread::spawn(move || {
        let _g = s2.lock();
        panic!("poison the lock");
    })
    .join();
    let mut ran = false;
    assert!(s.with(&mut |_| ran = true));
    assert!(ran);
    assert_eq!(s.lock().ticket_count(), 0);
}

/// The handle keeps the store alive and shares it with the caller's `Arc`.
#[test]
fn a_handle_shares_the_callers_store() {
    let s = store();
    let _handle = s.handle();
    assert_eq!(Arc::strong_count(&s), 2);
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn the_store_and_its_handle_cross_threads() {
    assert_send_sync::<LockedStore<MemorySessionStore>>();
    assert_send_sync::<tlskit::tls::SessionStoreHandle>();
}
