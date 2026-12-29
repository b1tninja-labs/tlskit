//! Secrets the command line holds itself: the listener's ticket key.

use tlskit::ct;
use tlskit::tls13_server_resume::TicketKey;

/// The ticket key of one `listen` run: held once, in one place on the heap, and wiped on drop. Its `Debug` is
/// redacted. Each connection's [`TicketKey`] is made from it (and wipes itself).
pub struct TicketSecret(Box<[u8; 32]>);

impl TicketSecret {
    /// A key filled by `fill`, in place.
    ///
    /// # Errors
    ///
    /// What `fill` returns.
    pub fn filled<E>(
        fill: impl FnOnce(&mut [u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<Self, E> {
        let mut key = Self(Box::new([0; 32]));
        fill(&mut key.0[..])?;
        Ok(key)
    }

    /// A key object for one engine.
    #[must_use]
    pub fn key(&self) -> TicketKey {
        TicketKey::new(*self.0)
    }

    /// Overwrites the key with zeros (also done on drop).
    pub fn wipe(&mut self) {
        ct::zeroize(&mut self.0[..]);
    }

    /// Whether the key is all zeros.
    #[must_use]
    pub fn is_wiped(&self) -> bool {
        ct::eq(&self.0[..], &[0; 32])
    }
}

impl Drop for TicketSecret {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl core::fmt::Debug for TicketSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TicketSecret(<redacted>)")
    }
}
