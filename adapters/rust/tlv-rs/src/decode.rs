// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

use scroll::{ctx::TryFromCtx, Endian, Pread};
use serde::Serialize;
use tlv_rs::raw_tlv::RawTLV;

#[derive(Serialize)]
pub struct Element {
    tag: String,
    value: String,
}

fn sequence<'a, const N: usize, L>(
    bytes: &'a [u8],
    reverse_tag: bool,
    order: Endian,
) -> Result<Vec<Element>, scroll::Error>
where
    L: TryFromCtx<'a, Endian, Error = scroll::Error> + TryInto<usize>,
{
    let mut offset = 0;
    let mut elements = Vec::new();
    while offset < bytes.len() {
        let node: RawTLV<[u8; N], L> = bytes.gread_with(&mut offset, order)?;
        let mut tag = node.tlv_type;
        if reverse_tag {
            tag.reverse();
        }
        elements.push(Element {
            tag: hex::encode(tag),
            value: hex::encode(node.slice),
        });
    }
    Ok(elements)
}

pub const LENGTH_WIDTHS: [u8; 4] = [1, 2, 4, 8];

pub fn decode(
    bytes: &[u8],
    tag_width: u8,
    length_width: u8,
    reverse_tag: bool,
    order: Endian,
) -> Result<Vec<Element>, scroll::Error> {
    macro_rules! with_tag {
        ($n:literal) => {
            match length_width {
                1 => sequence::<$n, u8>(bytes, reverse_tag, order),
                2 => sequence::<$n, u16>(bytes, reverse_tag, order),
                4 => sequence::<$n, u32>(bytes, reverse_tag, order),
                8 => sequence::<$n, u64>(bytes, reverse_tag, order),
                _ => unreachable!("length width checked before dispatch"),
            }
        };
    }
    match tag_width {
        1 => with_tag!(1),
        2 => with_tag!(2),
        3 => with_tag!(3),
        4 => with_tag!(4),
        5 => with_tag!(5),
        6 => with_tag!(6),
        7 => with_tag!(7),
        8 => with_tag!(8),
        _ => unreachable!("tag width checked before dispatch"),
    }
}
