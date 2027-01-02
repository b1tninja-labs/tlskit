//! The few pieces of DER that [`crate::ct`] and [`crate::ocsp`] walk and `x509kit` does not type: identifier octets of
//! one octet, definite lengths in the fewest octets (Rec. ITU-T X.690 (02/2021) clauses 8.1.2, 8.1.3 and 10.1).
//! Anything else is refused. Private: not a general reader.

/// One element: its identifier octet, its contents and its complete encoding.
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) whole: &'a [u8],
}

/// Takes the element at the front of `rest`.
pub(crate) fn take<'a>(rest: &mut &'a [u8]) -> Option<Tlv<'a>> {
    let input: &'a [u8] = rest;
    let (&tag, after) = input.split_first()?;
    // Tag numbers of 31 and more take further octets (8.1.2.4); nothing read here has one.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, mut after) = after.split_first()?;
    let length = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || after.len() < count {
            return None;
        }
        let (digits, tail) = after.split_at(count);
        after = tail;
        let length = digits
            .iter()
            .fold(0usize, |n, d| (n << 8) | usize::from(*d));
        if digits[0] == 0 || length < 0x80 {
            return None;
        }
        length
    };
    if after.len() < length {
        return None;
    }
    let (content, tail) = after.split_at(length);
    *rest = tail;
    Some(Tlv {
        tag,
        content,
        whole: &input[..input.len() - tail.len()],
    })
}

/// The element at the front of `rest`, if it has the identifier octet `tag`.
pub(crate) fn expect<'a>(rest: &mut &'a [u8], tag: u8) -> Option<Tlv<'a>> {
    take(rest).filter(|t| t.tag == tag)
}

/// Exactly one element with the identifier octet `tag` and nothing after it: its contents.
pub(crate) fn only(mut input: &[u8], tag: u8) -> Option<&[u8]> {
    let t = expect(&mut input, tag)?;
    input.is_empty().then_some(t.content)
}

/// Appends the element `tag` with `content` to `out`, the length in the fewest octets.
pub(crate) fn put(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len.to_be_bytes()[size_of::<usize>() - 1]);
    } else {
        let be = len.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (be.len() - skip).to_be_bytes()[size_of::<usize>() - 1]);
        out.extend_from_slice(&be[skip..]);
    }
    out.extend_from_slice(content);
}
