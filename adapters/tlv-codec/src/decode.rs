// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

use serde::Serialize;
use tlv_codec::{DecodeError, FixedLen, Tag, Tag1, Tag2, Tag4, TlvIter};

#[cfg(not(target_pointer_width = "64"))]
compile_error!("FixedLen<N> accumulates lengths in usize; the adapter requires a 64-bit target.");

#[derive(Serialize)]
pub struct Element {
    tag: String,
    value: String,
}

/// The built-in tag types render their decoded number at full width.
pub trait Render: Tag {
    fn hex(&self) -> String;
}

impl Render for Tag1 {
    fn hex(&self) -> String {
        format!("{:02x}", self.0)
    }
}

impl Render for Tag2 {
    fn hex(&self) -> String {
        format!("{:04x}", self.0)
    }
}

impl Render for Tag4 {
    fn hex(&self) -> String {
        format!("{:08x}", self.0)
    }
}

fn sequence<T: Render, const N: usize>(bytes: &[u8]) -> Result<Vec<Element>, DecodeError> {
    TlvIter::<T, FixedLen<N>>::with_codec(bytes, FixedLen::<N>)
        .map(|item| {
            item.map(|(tag, value)| Element {
                tag: tag.hex(),
                value: hex::encode(value),
            })
        })
        .collect()
}

/// Tag widths with a built-in tag type. Tag2 and Tag4 are big-endian.
pub const TAG_WIDTHS: [u8; 3] = [1, 2, 4];

pub fn decode(bytes: &[u8], tag_width: u8, length_width: u8) -> Result<Vec<Element>, DecodeError> {
    macro_rules! with_tag {
        ($tag:ty) => {
            match length_width {
                1 => sequence::<$tag, 1>(bytes),
                2 => sequence::<$tag, 2>(bytes),
                3 => sequence::<$tag, 3>(bytes),
                4 => sequence::<$tag, 4>(bytes),
                5 => sequence::<$tag, 5>(bytes),
                6 => sequence::<$tag, 6>(bytes),
                7 => sequence::<$tag, 7>(bytes),
                8 => sequence::<$tag, 8>(bytes),
                _ => unreachable!("length width checked before dispatch"),
            }
        };
    }
    match tag_width {
        1 => with_tag!(Tag1),
        2 => with_tag!(Tag2),
        4 => with_tag!(Tag4),
        _ => unreachable!("tag width checked before dispatch"),
    }
}
