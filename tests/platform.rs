//! The platform capabilities of `ROADMAP.md` M15: ignored stubs, filled in as each row is built
//! (`docs/notes/platform.md`).
//! The rows about loading system trust anchors are built: their tests are in `tlskit-trust/tests/platform.rs`.

#[test]
#[ignore = "not implemented: macos anchors apply the trust settings (ROADMAP.md, M15)"]
fn macos_anchors_apply_the_trust_settings() {}

#[test]
#[ignore = "not implemented: a key held by cng signs the handshake (ROADMAP.md, M15)"]
fn a_key_held_by_cng_signs_the_handshake() {}

#[test]
#[ignore = "not implemented: a named backend is used and nothing falls back (ROADMAP.md, M15)"]
fn a_named_backend_is_used_and_nothing_falls_back() {}

#[test]
#[ignore = "not implemented: the schannel backend completes a handshake both ways (ROADMAP.md, M15)"]
fn the_schannel_backend_completes_a_handshake_both_ways() {}

#[test]
#[ignore = "not implemented: native and schannel engines interoperate (ROADMAP.md, M15)"]
fn native_and_schannel_engines_interoperate() {}
