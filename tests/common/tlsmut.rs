//! A structure-aware mutator for `tests/fuzz_sweep.rs`: it changes a handshake message, or the handshake records of a
//! record stream, and writes every enclosing length again. An octet-level mutation inside a nested field nearly always
//! breaks an outer length and stops at the first parser; these reach the parsers underneath.
//!
//! It is its own walker, deliberately: it shares nothing with the decoders it feeds. `rnd(n)` returns a number below
//! `n`.

/// One mutation of `input`, and its name; `None` when `input` is neither a handshake message nor a record stream.
pub fn mutate(rnd: &mut dyn FnMut(usize) -> usize, input: &[u8]) -> Option<(Vec<u8>, String)> {
    if let Some(recs) = records(input) {
        return mutate_records(rnd, recs);
    }
    if is_message(input) {
        let (m, kind) = mutate_message(rnd, input);
        return Some((m, format!("structured {kind}")));
    }
    None
}

/// Exactly one handshake message: a type and a 24 bit length that covers the rest.
pub fn is_message(m: &[u8]) -> bool {
    m.len() >= 4 && u24(&m[1..4]) == m.len() - 4
}

/// `(type, version, body)` of each record, when `input` is nothing but whole TLS records.
pub fn records(mut input: &[u8]) -> Option<Vec<(u8, [u8; 2], Vec<u8>)>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        if input.len() < 5 || !(20..=23).contains(&input[0]) || input[1] != 3 {
            return None;
        }
        let len = u16_at(input, 3);
        let body = input.get(5..5 + len)?;
        out.push((input[0], [input[1], input[2]], body.to_vec()));
        input = &input[5 + len..];
    }
    (!out.is_empty()).then_some(out)
}

fn write_records(recs: &[(u8, [u8; 2], Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v, body) in recs {
        out.push(*t);
        out.extend_from_slice(v);
        push_u16(&mut out, body.len());
        out.extend_from_slice(body);
    }
    out
}

/// The handshake messages of a plaintext handshake record, when its body is exactly some.
fn messages(mut body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        if body.len() < 4 {
            return None;
        }
        let end = 4 + u24(&body[1..4]);
        out.push(body.get(..end)?.to_vec());
        body = &body[end..];
    }
    (!out.is_empty()).then_some(out)
}

fn mutate_records(
    rnd: &mut dyn FnMut(usize) -> usize,
    mut recs: Vec<(u8, [u8; 2], Vec<u8>)>,
) -> Option<(Vec<u8>, String)> {
    let hs: Vec<usize> = (0..recs.len())
        .filter(|&i| recs[i].0 == 22 && messages(&recs[i].2).is_some())
        .collect();
    let i = rnd(recs.len());
    let kind = match rnd(9) {
        0 => {
            recs.remove(i);
            "drop record".to_owned()
        }
        1 => {
            let r = recs[i].clone();
            recs.insert(i, r);
            "duplicate record".to_owned()
        }
        2 => {
            let j = rnd(recs.len());
            recs.swap(i, j);
            "reorder records".to_owned()
        }
        3 if !recs[i].2.is_empty() => {
            // Fragmentation: the same octets in two records, cut anywhere.
            let cut = rnd(recs[i].2.len());
            let tail = recs[i].2.split_off(cut);
            let r = (recs[i].0, recs[i].1, tail);
            recs.insert(i + 1, r);
            "split record".to_owned()
        }
        4 if i + 1 < recs.len() && recs[i].0 == recs[i + 1].0 => {
            let next = recs.remove(i + 1);
            recs[i].2.extend(next.2);
            "merge records".to_owned()
        }
        5 if !recs[i].2.is_empty() => {
            let keep = rnd(recs[i].2.len().min(40));
            recs[i].2.truncate(keep);
            "shorten record".to_owned()
        }
        _ if !hs.is_empty() => {
            let r = hs[rnd(hs.len())];
            let mut msgs = messages(&recs[r].2)?;
            let k = rnd(msgs.len());
            let (m, kind) = mutate_message(rnd, &msgs[k]);
            msgs[k] = m;
            recs[r].2 = msgs.concat();
            format!("record {r} message {k}: {kind}")
        }
        _ => return None,
    };
    // A record cannot say more than 65535.
    if recs.iter().any(|r| r.2.len() > 0xffff) {
        return None;
    }
    Some((write_records(&recs), format!("structured {kind}")))
}

/// One mutation of one handshake message, its header written again.
fn mutate_message(rnd: &mut dyn FnMut(usize) -> usize, m: &[u8]) -> (Vec<u8>, String) {
    let body = &m[4..];
    let at = match m[0] {
        1 => client_hello_extensions_at(body),
        2 => server_hello_extensions_at(body),
        8 => Some(0),
        _ => None,
    };
    // A ServerHello is also cut inside its fixed fields, which its extensions would otherwise always shield.
    if let Some(at) = at.filter(|_| m[0] != 2 || rnd(4) != 0) {
        if let Some(mut exts) = extensions(&body[at..]) {
            if !exts.is_empty() {
                let kind = mutate_extensions(rnd, &mut exts);
                let mut new = body[..at].to_vec();
                let list = write_extensions(&exts);
                push_u16(&mut new, list.len());
                new.extend(list);
                return (frame(m[0], &new), kind);
            }
        }
    }
    let mut new = body.to_vec();
    let kind = mutate_vector(rnd, &mut new);
    (frame(m[0], &new), format!("body {kind}"))
}

fn client_hello_extensions_at(b: &[u8]) -> Option<usize> {
    let mut at = 34;
    at += 1 + usize::from(*b.get(at)?);
    at += 2 + (usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?));
    at += 1 + usize::from(*b.get(at)?);
    (at + 2 <= b.len()).then_some(at)
}

fn server_hello_extensions_at(b: &[u8]) -> Option<usize> {
    let at = 35 + usize::from(*b.get(34)?) + 3;
    (at + 2 <= b.len()).then_some(at)
}

/// A whole `extensions<..>` list, length included.
pub fn extensions(b: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    if b.len() < 2 || u16_at(b, 0) != b.len() - 2 {
        return None;
    }
    let mut rest = &b[2..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let len = u16_at(rest, 2);
        out.push((u16_at(rest, 0) as u16, rest.get(4..4 + len)?.to_vec()));
        rest = &rest[4 + len..];
    }
    Some(out)
}

fn write_extensions(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, d) in exts {
        out.extend_from_slice(&t.to_be_bytes());
        push_u16(&mut out, d.len());
        out.extend_from_slice(d);
    }
    out
}

/// Extension types a TLS engine reads, to give one extension's body to another's parser.
const TYPES: [u16; 16] = [
    0, 1, 5, 10, 13, 16, 23, 35, 41, 42, 43, 44, 45, 50, 51, 65281,
];

fn mutate_extensions(
    rnd: &mut dyn FnMut(usize) -> usize,
    exts: &mut Vec<(u16, Vec<u8>)>,
) -> String {
    let i = rnd(exts.len());
    let typ = exts[i].0;
    let kind = match rnd(8) {
        0 => {
            exts.remove(i);
            "drop".to_owned()
        }
        1 => {
            let e = exts[i].clone();
            let j = rnd(exts.len() + 1);
            exts.insert(j, e);
            "duplicate".to_owned()
        }
        2 => {
            let j = rnd(exts.len());
            exts.swap(i, j);
            "reorder".to_owned()
        }
        3 => {
            exts[i].0 = TYPES[rnd(TYPES.len())];
            "retype".to_owned()
        }
        4 => {
            let j = rnd(exts.len());
            exts[i].1 = exts[j].1.clone();
            "borrow body".to_owned()
        }
        _ => match mutate_item(rnd, typ, &mut exts[i].1) {
            Some(kind) if rnd(4) != 0 => kind,
            _ => format!("body {}", mutate_vector(rnd, &mut exts[i].1)),
        },
    };
    // One extension may not outgrow its own length, nor the list its own.
    if exts.iter().map(|e| e.1.len() + 4).sum::<usize>() > 0xffff {
        exts.pop();
    }
    format!("extension {typ} {kind}")
}

/// For the two ClientHello extensions that hold items with lengths of their own, `key_share` and `pre_shared_key`:
/// mutates one key, identity or binder and writes its length and the list's again. `None` (and `data` untouched) for
/// any other extension or shape.
fn mutate_item(
    rnd: &mut dyn FnMut(usize) -> usize,
    typ: u16,
    data: &mut Vec<u8>,
) -> Option<String> {
    let mut at = 0;
    // `(prefix octets before the item's length, length octets, octets after the item)` of the items of each list.
    let shapes: &[(usize, usize, usize)] = match typ {
        51 => &[(2, 2, 0)],
        41 => &[(0, 2, 4), (0, 1, 0)],
        _ => return None,
    };
    let mut lists = Vec::new();
    for &(before, width, after) in shapes {
        let end = at + 2 + u16_at(data.get(at..at + 2)?, 0);
        let mut rest = data.get(at + 2..end)?;
        let mut items = Vec::new();
        while !rest.is_empty() {
            let head = rest.get(..before + width)?;
            let len = head[before..]
                .iter()
                .fold(0, |n, &b| n << 8 | usize::from(b));
            let item = rest.get(before + width..before + width + len)?.to_vec();
            let tail = rest.get(before + width + len..before + width + len + after)?;
            items.push((head[..before].to_vec(), item, tail.to_vec()));
            rest = &rest[before + width + len + after..];
        }
        lists.push(items);
        at = end;
    }
    if at != data.len() || lists.iter().any(Vec::is_empty) {
        return None;
    }
    let l = rnd(lists.len());
    let i = rnd(lists[l].len());
    let kind = mutate_vector(rnd, &mut lists[l][i].1);
    lists[l][i].1.truncate((1 << (8 * shapes[l].1)) - 1);
    let mut out = Vec::new();
    for (items, &(_, width, _)) in lists.iter().zip(shapes) {
        let mut list = Vec::new();
        for (head, item, tail) in items {
            list.extend_from_slice(head);
            let len = item.len().to_be_bytes();
            list.extend_from_slice(&len[len.len() - width..]);
            list.extend_from_slice(item);
            list.extend_from_slice(tail);
        }
        push_u16(&mut out, list.len().min(0xffff));
        out.extend(list);
    }
    *data = out;
    Some(format!("list {l} item {i} {kind}"))
}

/// Mutates `v`; when it is one vector behind a 16 or 8 bit length (or 24 bit), the change is inside the vector and
/// the length is written again, down to a vector inside it.
fn mutate_vector(rnd: &mut dyn FnMut(usize) -> usize, v: &mut Vec<u8>) -> String {
    let prefix = if v.len() >= 3 && u24(v) == v.len() - 3 {
        3
    } else if v.len() >= 2 && u16_at(v, 0) == v.len() - 2 {
        2
    } else {
        usize::from(!v.is_empty() && usize::from(v[0]) == v.len() - 1)
    };
    if prefix > 0 && rnd(4) != 0 {
        let mut inner = v.split_off(prefix);
        let kind = mutate_vector(rnd, &mut inner);
        let max = (1usize << (8 * prefix)) - 1;
        inner.truncate(max);
        let len = inner.len().to_be_bytes();
        v.copy_from_slice(&len[len.len() - prefix..]);
        v.extend(inner);
        return format!("in a {prefix} octet vector, {kind}");
    }
    let n = v.len();
    match rnd(6) {
        0 if n > 0 => {
            v.truncate(rnd(n));
            "shortened"
        }
        1 if n > 0 => {
            let a = rnd(n);
            let end = a + 1 + rnd((n - a).min(64));
            v.drain(a..end);
            "range removed"
        }
        2 if n > 0 => {
            let a = rnd(n);
            let end = a + 1 + rnd((n - a).min(64));
            let copy = v[a..end].to_vec();
            v.splice(a..a, copy);
            "range repeated"
        }
        3 if n > 0 => {
            let i = rnd(n);
            v[i] ^= 1 << rnd(8);
            "bit flipped"
        }
        4 => {
            v.clear();
            "emptied"
        }
        _ => {
            for _ in 0..=rnd(40) {
                v.push(rnd(256) as u8);
            }
            "extended"
        }
    }
    .to_owned()
}

fn frame(t: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len().min(0xff_ffff);
    let mut out = vec![t, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    out.extend_from_slice(&body[..len]);
    out
}

fn push_u16(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u16).to_be_bytes());
}

fn u16_at(b: &[u8], at: usize) -> usize {
    usize::from(b[at]) << 8 | usize::from(b[at + 1])
}

fn u24(b: &[u8]) -> usize {
    usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2])
}
