//! The ClientHello the differential tests start from and mutate, shared by `tests/differential.rs` and
//! `tlskit-cli/tests/differential.rs`. Nothing here is used by the library.
#![allow(dead_code, clippy::pedantic)]

// ---- the hello -------------------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct Hello {
    pub session_id: Vec<u8>,
    pub suites: Vec<u8>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

pub fn base(tls13: bool, dtls: bool) -> Hello {
    let mut extensions = vec![
        (10, vec![0, 4, 0, 0x1d, 0, 0x17]),
        (11, vec![1, 0]),
        (13, vec![0, 2, 4, 3]),
        (23, vec![]),
        (0xff01, vec![0]),
    ];
    if tls13 {
        let versions = if dtls {
            vec![4, 0xfe, 0xfc, 0xfe, 0xfd]
        } else {
            vec![4, 3, 4, 3, 3]
        };
        extensions.push((43, versions));
        let key = tlskit::x25519::SecretKey::from_random_octets([0x33; 32]).public_key();
        let mut ks = vec![0, 36, 0, 0x1d, 0, 32];
        ks.extend_from_slice(&key);
        extensions.push((51, ks));
    }
    Hello {
        session_id: if dtls { vec![] } else { vec![0x9c; 32] },
        suites: vec![0x13, 0x01, 0xc0, 0x2b, 0xc0, 0x09],
        compression: vec![0],
        extensions,
    }
}

impl Hello {
    /// The body; `cookie` for the DTLS form.
    pub fn body(&self, cookie: Option<&[u8]>) -> Vec<u8> {
        let dtls = cookie.is_some();
        let mut b = if dtls { vec![0xfe, 0xfd] } else { vec![3, 3] };
        b.extend_from_slice(&[0x11; 32]);
        b.push(self.session_id.len() as u8);
        b.extend_from_slice(&self.session_id);
        if let Some(c) = cookie {
            b.push(c.len() as u8);
            b.extend_from_slice(c);
        }
        b.extend_from_slice(&(self.suites.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.suites);
        b.push(self.compression.len() as u8);
        b.extend_from_slice(&self.compression);
        let mut e = Vec::new();
        for (t, d) in &self.extensions {
            e.extend_from_slice(&t.to_be_bytes());
            e.extend_from_slice(&(d.len() as u16).to_be_bytes());
            e.extend_from_slice(d);
        }
        b.extend_from_slice(&(e.len() as u16).to_be_bytes());
        b.extend_from_slice(&e);
        b
    }
}

pub fn message(body: &[u8]) -> Vec<u8> {
    let mut m = vec![1];
    m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

/// The offsets in a body: where each length field starts, its width, and where the compression methods end.
pub struct Layout {
    pub lengths: Vec<(String, usize, usize)>,
    pub compression_end: usize,
}

pub fn layout(h: &Hello, dtls: bool) -> Layout {
    let mut at = 34;
    let mut lengths = vec![("session_id".to_owned(), at, 1)];
    at += 1 + h.session_id.len();
    if dtls {
        lengths.push(("cookie".to_owned(), at, 1));
        at += 1;
    }
    lengths.push(("cipher_suites".to_owned(), at, 2));
    at += 2 + h.suites.len();
    lengths.push(("compression_methods".to_owned(), at, 1));
    at += 1 + h.compression.len();
    let compression_end = at;
    lengths.push(("extensions".to_owned(), at, 2));
    at += 2;
    for (t, d) in &h.extensions {
        lengths.push((format!("extension {t}"), at + 2, 2));
        at += 4 + d.len();
    }
    Layout {
        lengths,
        compression_end,
    }
}

/// Bodies that no syntax of a ClientHello admits.
pub fn unparsable(h: &Hello, cookie: Option<&[u8]>) -> Vec<(String, Vec<u8>)> {
    let body = h.body(cookie);
    let l = layout(h, cookie.is_some());
    let mut out = Vec::new();
    for n in 0..body.len() {
        // Cut after the compression methods it is a hello without extensions, which TLS 1.2 admits.
        if n != l.compression_end {
            out.push((format!("cut to {n}"), body[..n].to_vec()));
        }
    }
    for extra in [1, 2] {
        let mut b = body.clone();
        b.extend(std::iter::repeat_n(0, extra));
        out.push((format!("{extra} trailing octets"), b));
    }
    for (name, at, width) in &l.lengths {
        let mut b = body.clone();
        b[*at..*at + *width].fill(0xff);
        out.push((format!("{name} length past the end"), b));
    }
    let mut x = h.clone();
    x.session_id = vec![0; 33];
    out.push(("session_id of 33".into(), x.body(cookie)));
    let mut x = h.clone();
    x.suites.pop();
    out.push(("odd cipher_suites".into(), x.body(cookie)));
    let mut x = h.clone();
    x.suites.clear();
    out.push(("empty cipher_suites".into(), x.body(cookie)));
    let mut x = h.clone();
    x.compression.clear();
    out.push(("empty compression_methods".into(), x.body(cookie)));
    out
}

/// Bodies with one extension type twice.
pub fn duplicated(h: &Hello, cookie: Option<&[u8]>) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = h
        .extensions
        .iter()
        .map(|e| {
            let mut x = h.clone();
            x.extensions.push(e.clone());
            (format!("extension {} twice", e.0), x.body(cookie))
        })
        .collect();
    let mut x = h.clone();
    x.extensions.push((0xfafa, vec![]));
    x.extensions.push((0xfafa, vec![]));
    out.push(("unknown extension twice".into(), x.body(cookie)));
    out
}
