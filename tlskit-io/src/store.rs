//! A session store behind a lock, for the facade's [`tlskit::tls::SharedSessionStore`].
//!
//! The core crate is `no_std` and holds no lock, so a [`tlskit::tls::Client`] that is `Send` reaches its session
//! store through a trait the caller implements. [`LockedStore`] is that implementation over `std::sync::Mutex`: the
//! facade `try_lock`s it inside a call, a busy store is skipped (or fails [`tlskit::tls::Client::new_at`]), and the
//! caller keeps the `Arc` to look inside or to persist what the connections stored.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tlskit::resume::SessionStore;
use tlskit::tls::{SessionStoreHandle, SharedSessionStore};

/// A [`SessionStore`] behind a `Mutex`, shared by the connections that carry its [`LockedStore::handle`].
pub struct LockedStore<S>(Mutex<S>);

impl<S: SessionStore + Send + 'static> LockedStore<S> {
    /// Wraps `store` in an `Arc` the caller can keep.
    #[must_use]
    pub fn new(store: S) -> Arc<Self> {
        Arc::new(Self(Mutex::new(store)))
    }

    /// The store, locked for the caller. A store whose lock was poisoned by a panic elsewhere is still returned: it
    /// holds only tickets and sessions, and the facade treats a missing one as a full handshake.
    pub fn lock(&self) -> MutexGuard<'_, S> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A handle for [`tlskit::tls::ConfigBuilder::session_store`] to this store; the `Arc` stays with the caller.
    #[must_use]
    pub fn handle(self: &Arc<Self>) -> SessionStoreHandle {
        SessionStoreHandle::shared(self.clone())
    }
}

impl<S: SessionStore + Send + 'static> SharedSessionStore for LockedStore<S> {
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
        match self.0.try_lock() {
            Ok(mut store) => f(&mut *store),
            Err(std::sync::TryLockError::Poisoned(p)) => f(&mut *p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => return false,
        }
        true
    }
}
