//! ML-KEM key exchange for the TLS 1.3 engines: the pure groups and the hybrids (private module, `docs/notes/tls-mlkem.md`).
//!
//! Sources: `draft-ietf-tls-mlkem-11` (an Internet-Draft, work in progress) for `MLKEM512`, `MLKEM768` and `MLKEM1024`;
//! RFC 10024 section 4 for `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, with RFC 9954 section 3 for
//! the framework. The client's `key_exchange` is the encapsulation key (hybrid: concatenated with the ECDHE share), the
//! server's is the ciphertext (hybrid: concatenated with its ECDHE share), the shared secret is the KEM output (hybrid:
//! concatenated with the ECDHE secret) and takes the place of the (EC)DHE secret in the key schedule.
//!
//! The order inside a hybrid is the group's, not a convention: `X25519MLKEM768` puts the ML-KEM part first, the two
//! `secp` groups put the ECDHE part first (RFC 10024 4.1, 4.2, 4.3, section 5 gives the reason).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};

use crate::error::{Alert, Error, Result};
use crate::mlkem::{self, DecapsulationKey, EncapsulationKey, ParameterSet};
use crate::tls13::Ephemeral;
use crate::tls13_keys::Secret;
use crate::{ct, p256, p384, x25519};

/// Octets of seed an ML-KEM key pair is generated from (`d` then `z`, FIPS 203 Algorithm 16).
const SEED_LEN: usize = mlkem::SEED_LEN;

/// An ML-KEM group of the TLS 1.3 registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KemGroup {
    MlKem512,
    MlKem768,
    MlKem1024,
    X25519MlKem768,
    SecP256r1MlKem768,
    SecP384r1MlKem1024,
}

/// The traditional half of a hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Classical {
    X25519,
    P256,
    P384,
}

impl Classical {
    /// Length of the key share (RFC 9846 4.3.8.2: the uncompressed point, or the X25519 value).
    const fn share_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 => 65,
            Self::P384 => 97,
        }
    }

    /// Length of the random octets a private key is made from.
    const fn secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 => 32,
            Self::P384 => 48,
        }
    }
}

impl KemGroup {
    pub(crate) const fn from_code_point(g: u16) -> Option<Self> {
        Some(match g {
            0x0200 => Self::MlKem512,
            0x0201 => Self::MlKem768,
            0x0202 => Self::MlKem1024,
            0x11EC => Self::X25519MlKem768,
            0x11EB => Self::SecP256r1MlKem768,
            0x11ED => Self::SecP384r1MlKem1024,
            _ => return None,
        })
    }

    const fn params(self) -> ParameterSet {
        match self {
            Self::MlKem512 => ParameterSet::MlKem512,
            Self::MlKem768 | Self::X25519MlKem768 | Self::SecP256r1MlKem768 => {
                ParameterSet::MlKem768
            }
            Self::MlKem1024 | Self::SecP384r1MlKem1024 => ParameterSet::MlKem1024,
        }
    }

    const fn classical(self) -> Option<Classical> {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => None,
            Self::X25519MlKem768 => Some(Classical::X25519),
            Self::SecP256r1MlKem768 => Some(Classical::P256),
            Self::SecP384r1MlKem1024 => Some(Classical::P384),
        }
    }

    /// Whether the traditional part comes first in a share and in the shared secret (RFC 10024 4.1 to 4.3).
    const fn classical_first(self) -> bool {
        matches!(self, Self::SecP256r1MlKem768 | Self::SecP384r1MlKem1024)
    }

    const fn classical_share_len(self) -> usize {
        match self.classical() {
            Some(c) => c.share_len(),
            None => 0,
        }
    }

    const fn classical_secret_len(self) -> usize {
        match self.classical() {
            Some(c) => c.secret_len(),
            None => 0,
        }
    }

    /// Length of the random octets one connection needs for this group: the traditional private key (if any), then
    /// the 64-octet ML-KEM seed `d || z`. A server uses the first 32 octets of the seed as the encapsulation message
    /// `m` and ignores the rest.
    pub(crate) const fn secret_len(self) -> usize {
        self.classical_secret_len() + SEED_LEN
    }

    /// Splits a `key_exchange` whose ML-KEM part has `kem_len` octets into (traditional part, ML-KEM part); `None`
    /// when the length is not exactly the group's.
    fn split(self, share: &[u8], kem_len: usize) -> Option<(Option<&[u8]>, &[u8])> {
        let c = self.classical_share_len();
        if share.len() != c + kem_len {
            return None;
        }
        Some(if c == 0 {
            (None, share)
        } else if self.classical_first() {
            (Some(&share[..c]), &share[c..])
        } else {
            (Some(&share[kem_len..]), &share[..kem_len])
        })
    }

    /// The group's concatenation of a traditional part and an ML-KEM part (shares and shared secrets alike).
    fn join(self, classical: Option<&[u8]>, kem: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(classical.map_or(0, <[u8]>::len) + kem.len());
        match (classical, self.classical_first()) {
            (None, _) => v.extend_from_slice(kem),
            (Some(c), true) => {
                v.extend_from_slice(c);
                v.extend_from_slice(kem);
            }
            (Some(c), false) => {
                v.extend_from_slice(kem);
                v.extend_from_slice(c);
            }
        }
        v
    }
}

/// The [`Ephemeral`] of an ML-KEM group made from its drawn secret (which is wiped), for the engines that draw one
/// group at a time (DTLS 1.3).
pub(crate) fn ephemeral(group: u16, secret: Vec<u8>, server: bool) -> Result<Ephemeral> {
    let mut extra = crate::tls13::ExtraSecrets::default();
    extra.kem_secrets.push((group, secret));
    extra
        .into_ephemerals(server)?
        .pop()
        .map(|(_, e)| e)
        .ok_or(Error::Alert(Alert::InternalError))
}

/// Draws the random octets of [`KemGroup::secret_len`]: a valid traditional private key, then the ML-KEM seed.
pub(crate) fn draw_secret(rng: &mut dyn crate::tls::Random, group: KemGroup) -> Result<Vec<u8>> {
    use crate::tls::{RandomError, draw, draw_scalar};
    let mut v = alloc::vec![0u8; group.secret_len()];
    let c = group.classical_secret_len();
    let r = (|| -> Result<()> {
        match group.classical() {
            None => {}
            Some(Classical::X25519) => {
                let mut k = draw::<32>(rng)?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
            Some(Classical::P256) => {
                let mut k =
                    draw_scalar::<32>(rng, |b| p256::SecretKey::from_random_octets(b).is_ok())?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
            Some(Classical::P384) => {
                let mut k =
                    draw_scalar::<48>(rng, |b| p384::SecretKey::from_random_octets(b).is_ok())?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
        }
        rng.fill(&mut v[c..])
            .map_err(|RandomError| Error::Invalid("random source failed"))
    })();
    if let Err(e) = r {
        ct::zeroize(&mut v);
        return Err(e);
    }
    Ok(v)
}

/// The traditional private key of a hybrid, as an [`Ephemeral`] (never an ML-KEM variant).
fn classical_key(group: KemGroup, secret: &[u8]) -> Result<Option<Box<Ephemeral>>> {
    Ok(match group.classical() {
        None => None,
        Some(Classical::X25519) => {
            let s: &[u8; 32] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::X25519(
                x25519::SecretKey::from_random_octets(*s),
            )))
        }
        Some(Classical::P256) => {
            let s: &[u8; 32] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::P256(
                p256::SecretKey::from_random_octets(s)?,
            )))
        }
        Some(Classical::P384) => {
            let s: &[u8; 48] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::P384(
                p384::SecretKey::from_random_octets(s)?,
            )))
        }
    })
}

const fn illegal() -> Error {
    Error::Alert(Alert::IllegalParameter)
}

/// The client half: the ML-KEM seed until the key pair is first needed, then the decapsulation key (each wiped when
/// dropped), and, for a hybrid, the traditional private key.
///
/// The key pair is generated on first use, in [`KemClient::public`] or [`KemClient::agree`], and at most once: a client
/// configured with several ML-KEM groups sends a share for some of them only, and the others are needed only if a
/// `HelloRetryRequest` selects them. No randomness is drawn later: the seed is the caller's, taken at construction. The
/// cells make this type `Send` and not `Sync`, as the engines that hold it already are.
///
/// The seed is on the heap, filled in place from the caller's slice: this type is returned and boxed by value, and a
/// move of it copies the pointer, not the seed, so no frame it passes through is left holding `d` and `z`.
pub(crate) struct KemClient {
    group: KemGroup,
    /// `d` then `z` (FIPS 203 Algorithm 16), on the heap; all zero once the key pair exists.
    seed: RefCell<Box<[[u8; 32]; 2]>>,
    /// The encapsulation key and the decapsulation key, once generated.
    pair: OnceCell<(Vec<u8>, DecapsulationKey)>,
    classical: Option<Box<Ephemeral>>,
}

impl KemClient {
    /// Takes the secret of the group, [`KemGroup::secret_len`] octets. Only the traditional key of a hybrid is built
    /// here; the ML-KEM seed is stored.
    pub(crate) fn new(group: KemGroup, secret: &[u8]) -> Result<Self> {
        if secret.len() != group.secret_len() {
            return Err(Error::Invalid("ML-KEM group secret length"));
        }
        let c = group.classical_secret_len();
        let classical = classical_key(group, &secret[..c])?;
        // Zeros are allocated and the seed is copied into the allocation: it never exists as a local of this frame.
        let mut seed = Box::new([[0u8; 32]; 2]);
        let (d, z) = secret[c..].split_at(SEED_LEN / 2);
        seed[0].copy_from_slice(d);
        seed[1].copy_from_slice(z);
        Ok(Self {
            group,
            seed: RefCell::new(seed),
            pair: OnceCell::new(),
            classical,
        })
    }

    /// The key pair, generated from the seed the first time. `d` and `z` are read where they lie, on the heap, and
    /// wiped there once the pair exists: this crate makes no copy of them.
    fn pair(&self) -> &(Vec<u8>, DecapsulationKey) {
        self.pair.get_or_init(|| {
            // No borrow of the seed outlives this closure or `drop`, so this cannot be a second one.
            let mut seed = self.seed.borrow_mut();
            count_key_generation();
            let (ek, dk) = mlkem::generate_from_seed(self.group.params(), &seed[0], &seed[1]);
            wipe_seed(&mut seed);
            (ek.as_bytes().to_vec(), dk)
        })
    }

    /// The client's `key_exchange`.
    pub(crate) fn public(&self) -> Vec<u8> {
        let c = self.classical.as_ref().map(|e| e.public());
        self.group.join(c.as_deref(), &self.pair().0)
    }

    /// The shared secret from the server's `key_exchange`. A share of the wrong length, and an invalid traditional
    /// part, are `illegal_parameter`; a decapsulation failure that is not a length error is `internal_error`
    /// (draft-ietf-tls-mlkem-11 section 4.2, RFC 10024 4.2).
    pub(crate) fn agree(&self, share: &[u8]) -> Result<Secret> {
        let (cl, kem) = self
            .group
            .split(share, self.group.params().ciphertext_len())
            .ok_or_else(illegal)?;
        let ss = mlkem::decapsulate(&self.pair().1, kem)
            .map_err(|_| Error::Alert(Alert::InternalError))?;
        let cs = match (&self.classical, cl) {
            (Some(k), Some(peer)) => Some(k.agree(peer)?),
            _ => None,
        };
        Ok(combine(self.group, cs.as_ref(), ss.as_bytes()))
    }
}

impl Drop for KemClient {
    fn drop(&mut self) {
        // The decapsulation key wipes itself (`mlkem::DecapsulationKey`).
        wipe_seed(self.seed.get_mut());
    }
}

/// Overwrites `d` and `z` in place.
fn wipe_seed(seed: &mut [[u8; 32]; 2]) {
    for half in seed.iter_mut() {
        ct::zeroize(half);
    }
}

/// The server half: the encapsulation message `m` (wiped when dropped) and, for a hybrid, the traditional private key.
pub(crate) struct KemServer {
    group: KemGroup,
    m: [u8; 32],
    classical: Option<Box<Ephemeral>>,
}

impl KemServer {
    /// Builds the server half from [`KemGroup::secret_len`] octets (the first 32 of the seed are `m`).
    pub(crate) fn new(group: KemGroup, secret: &[u8]) -> Result<Self> {
        if secret.len() != group.secret_len() {
            return Err(Error::Invalid("ML-KEM group secret length"));
        }
        let c = group.classical_secret_len();
        let classical = classical_key(group, &secret[..c])?;
        let m: [u8; 32] = secret[c..c + 32].try_into().map_err(|_| illegal())?;
        Ok(Self {
            group,
            m,
            classical,
        })
    }

    /// Answers the client's `key_exchange`: the server's `key_exchange` and the shared secret. The encapsulation key
    /// goes through the FIPS 203 section 7.2 check (`illegal_parameter` when it fails), the traditional part through
    /// the validation of RFC 9846 4.3.8.2 and 7.4.2 (RFC 10024 4.2).
    pub(crate) fn respond(&self, client_share: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let (cl, ek) = self
            .group
            .split(client_share, self.group.params().encapsulation_key_len())
            .ok_or_else(illegal)?;
        let ek = EncapsulationKey::from_bytes(self.group.params(), ek).map_err(|_| illegal())?;
        let classical = match (&self.classical, cl) {
            (Some(k), Some(peer)) => Some((k.public(), k.agree(peer)?)),
            _ => None,
        };
        let (ct, ss) = mlkem::encapsulate_with_message(&ek, &self.m);
        let share = self
            .group
            .join(classical.as_ref().map(|(p, _)| p.as_slice()), &ct);
        let secret = combine(
            self.group,
            classical.as_ref().map(|(_, s)| s),
            ss.as_bytes(),
        );
        Ok((share, secret))
    }
}

impl Drop for KemServer {
    fn drop(&mut self) {
        ct::zeroize(&mut self.m);
    }
}

/// The shared secret of the group: the KEM output alone, or joined with the traditional secret in the group's order.
fn combine(group: KemGroup, classical: Option<&Secret>, kem: &[u8]) -> Secret {
    let mut v = group.join(classical.map(Secret::as_bytes), kem);
    let s = Secret::from_slice(&v);
    ct::zeroize(&mut v);
    s
}

/// Counts a key generation of a client half, in the unit tests only (`tests::KEY_GENERATIONS`).
#[cfg(not(test))]
const fn count_key_generation() {}

#[cfg(test)]
use tests::count_key_generation;

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::Cell;

    use super::{KemClient, KemGroup, KemServer, SEED_LEN};
    use crate::auth::{Authenticator, ServerAuth, Verdict};
    use crate::p256;
    use crate::signer::EcdsaSigner;
    use crate::tls13::{
        CipherSuite, Client, ClientInputs, Config, ExtraSecrets, NamedGroup, Server, ServerConfig,
        ServerInputs,
    };
    use alloc::boxed::Box;

    std::thread_local! {
        /// ML-KEM key generations done by client halves on this thread (each test runs on its own thread).
        static KEY_GENERATIONS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn count_key_generation() {
        KEY_GENERATIONS.with(|c| c.set(c.get() + 1));
    }

    fn key_generations() -> usize {
        KEY_GENERATIONS.with(Cell::get)
    }

    const GROUPS: [KemGroup; 6] = [
        KemGroup::MlKem512,
        KemGroup::MlKem768,
        KemGroup::MlKem1024,
        KemGroup::X25519MlKem768,
        KemGroup::SecP256r1MlKem768,
        KemGroup::SecP384r1MlKem1024,
    ];

    const X25519: u16 = 0x001d;
    const MLKEM768: u16 = 0x0201;
    const MLKEM1024: u16 = 0x0202;
    const X25519_MLKEM768: u16 = 0x11EC;

    fn secret(group: KemGroup, seed: u8) -> Vec<u8> {
        (0u8..)
            .take(group.secret_len())
            .map(|i| seed.wrapping_add(1).wrapping_mul(7).wrapping_add(i) | 1)
            .collect()
    }

    /// The seed stays where it was written when the half is moved: `tls13::ExtraSecrets::into_ephemerals` takes the
    /// half by value out of `new` and boxes it, and an inline seed would be copied by each of those moves, leaving
    /// `d` and `z` in the frames it passed through, which no `Drop` wipes.
    #[test]
    fn moving_a_client_half_does_not_copy_its_seed() {
        for group in GROUPS {
            let s = secret(group, 5);
            let client = KemClient::new(group, &s).unwrap();
            let at = client.seed.borrow().as_ptr();
            let boxed = Box::new(client);
            assert_eq!(boxed.seed.borrow().as_ptr(), at, "{group:?}");
            assert_eq!(
                boxed.seed.borrow().concat(),
                s[group.classical_secret_len()..],
                "{group:?}"
            );
        }
    }

    #[test]
    fn a_client_half_generates_its_key_pair_on_first_use_and_only_once() {
        for group in GROUPS {
            let before = key_generations();
            let s = secret(group, 3);
            let client = KemClient::new(group, &s).unwrap();
            assert_eq!(key_generations(), before, "{group:?}: none at construction");
            assert_eq!(
                client.seed.borrow().concat(),
                s[group.classical_secret_len()..],
                "{group:?}: the seed is kept until it is needed"
            );
            assert!(client.pair.get().is_none(), "{group:?}");

            let share = client.public();
            assert_eq!(key_generations(), before + 1, "{group:?}: on first use");
            assert_eq!(
                client.seed.borrow().concat(),
                [0u8; SEED_LEN],
                "{group:?}: the seed is wiped once the key pair exists"
            );
            assert_eq!(client.public(), share, "{group:?}: the same share again");

            let server = KemServer::new(group, &secret(group, 9)).unwrap();
            let (answer, theirs) = server.respond(&share).unwrap();
            let ours = client.agree(&answer).unwrap();
            assert!(ours == theirs, "{group:?}: both sides agree");
            assert_eq!(key_generations(), before + 1, "{group:?}: only once");
        }
    }

    #[test]
    fn a_client_half_that_agrees_first_gives_the_same_secret() {
        // `agree` before `public` is not an order the engines use; it must still generate, once, and agree.
        for group in GROUPS {
            let s = secret(group, 5);
            let share = KemClient::new(group, &s).unwrap().public();
            let (answer, theirs) = KemServer::new(group, &secret(group, 11))
                .unwrap()
                .respond(&share)
                .unwrap();
            let before = key_generations();
            let client = KemClient::new(group, &s).unwrap();
            assert!(client.agree(&answer).unwrap() == theirs, "{group:?}");
            assert_eq!(client.public(), share, "{group:?}");
            assert_eq!(key_generations(), before + 1, "{group:?}");
        }
    }

    struct AcceptAll;

    impl Authenticator for AcceptAll {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept(crate::auth::Proof::dangerously_assume_signature_verified())
        }
    }

    fn extra(groups: &[u16], seed: u8) -> ExtraSecrets {
        let mut e = ExtraSecrets::default();
        for &g in groups {
            if let Some(kg) = KemGroup::from_code_point(g) {
                e.kem_secrets.push((g, secret(kg, seed)));
            }
        }
        e
    }

    fn client(groups: &[u16], shares: &[u16]) -> Client<AcceptAll> {
        let cfg = Config {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            supported_groups: groups.to_vec(),
            key_share_groups: shares.iter().copied().map(NamedGroup).collect(),
            signature_algorithms: vec![0x0403],
            ..Config::default()
        };
        let inputs = ClientInputs {
            random: [0x31; 32],
            legacy_session_id: Vec::new(),
            x25519_secret: Some([0x32; 32]),
            p256_secret: None,
            p384_secret: None,
        };
        Client::new_with_groups(cfg, inputs, extra(groups, 0x33), AcceptAll).unwrap()
    }

    fn server(groups: &[u16]) -> Server<EcdsaSigner> {
        let cfg = ServerConfig {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: groups.iter().copied().map(NamedGroup).collect(),
            certificate_chain: vec![vec![0x30, 0x03, 0x02, 0x01, 0x05]],
            ..ServerConfig::default()
        };
        let inputs = ServerInputs {
            random: [0x41; 32],
            x25519_secret: Some([0x42; 32]),
            p256_secret: None,
            p384_secret: None,
        };
        let key = p256::SecretKey::from_random_octets(&[0x43; 32]).unwrap();
        Server::new_with_groups(cfg, inputs, extra(groups, 0x44), EcdsaSigner::p256(key)).unwrap()
    }

    /// Runs the handshake to the end and says whether the server sent a `HelloRetryRequest`.
    fn connect(c: &mut Client<AcceptAll>, s: &mut Server<EcdsaSigner>) -> bool {
        for _ in 0..16 {
            let a = c.take_output();
            let b = s.take_output();
            if a.is_empty() && b.is_empty() {
                break;
            }
            if !a.is_empty() {
                s.handle_input(&a).unwrap();
            }
            if !b.is_empty() {
                c.handle_input(&b).unwrap();
            }
        }
        assert!(c.is_connected() && s.is_connected());
        s.handshake().retry_sent()
    }

    /// The row `tls13_kem lazy key generation` of `ROADMAP.md`: a group whose share is not sent costs no key
    /// generation, on the direct path and after a `HelloRetryRequest` that selects another group.
    #[test]
    fn a_handshake_generates_ml_kem_key_pairs_only_for_the_shares_it_sends() {
        let offered = [X25519, MLKEM768, X25519_MLKEM768, MLKEM1024];

        // Direct: the one share is X25519, the server takes it. No ML-KEM key pair is ever made.
        let before = key_generations();
        let mut c = client(&offered, &[X25519]);
        let mut s = server(&[X25519]);
        assert!(!connect(&mut c, &mut s));
        assert_eq!(c.named_group(), Some(NamedGroup(X25519)));
        assert_eq!(key_generations(), before, "direct, no ML-KEM share sent");

        // Direct: the one share is an ML-KEM group. One key pair, however often the ClientHello is encoded.
        let before = key_generations();
        let mut c = client(&offered, &[X25519_MLKEM768]);
        let mut s = server(&[X25519_MLKEM768]);
        assert!(!connect(&mut c, &mut s));
        assert_eq!(c.named_group(), Some(NamedGroup(X25519_MLKEM768)));
        assert_eq!(key_generations(), before + 1, "direct, one ML-KEM share");

        // HelloRetryRequest to an ML-KEM group: exactly the selected group's key pair, made when it is asked for.
        let before = key_generations();
        let mut c = client(&offered, &[X25519]);
        let mut s = server(&[MLKEM1024]);
        let first = c.take_output();
        assert_eq!(key_generations(), before, "none for the first ClientHello");
        s.handle_input(&first).unwrap();
        assert!(connect(&mut c, &mut s), "a HelloRetryRequest was sent");
        assert_eq!(c.named_group(), Some(NamedGroup(MLKEM1024)));
        assert_eq!(key_generations(), before + 1, "after the retry");

        // HelloRetryRequest away from an ML-KEM group: the first share's key pair and no other.
        let before = key_generations();
        let mut c = client(&offered, &[MLKEM768]);
        let mut s = server(&[X25519]);
        assert!(connect(&mut c, &mut s));
        assert_eq!(c.named_group(), Some(NamedGroup(X25519)));
        assert_eq!(key_generations(), before + 1, "the share that was sent");
    }
}
