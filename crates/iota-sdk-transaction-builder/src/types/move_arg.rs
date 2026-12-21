// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::Digest;

/// Pure BCS bytes
#[derive(Clone, Debug, Default)]
pub struct PureBytes(pub Vec<u8>);

/// A trait which defines how types are serialized for move calls.
pub trait MoveArg {
    /// Get the pure BCS bytes.
    fn pure_bytes(self) -> PureBytes;
}

impl MoveArg for PureBytes {
    fn pure_bytes(self) -> PureBytes {
        self
    }
}

impl MoveArg for &Digest {
    fn pure_bytes(self) -> PureBytes {
        PureBytes(bcs::to_bytes(self).expect("bcs serialization failed"))
    }
}

impl MoveArg for Digest {
    fn pure_bytes(self) -> PureBytes {
        PureBytes(bcs::to_bytes(&self).expect("bcs serialization failed"))
    }
}

impl MoveArg for &str {
    fn pure_bytes(self) -> PureBytes {
        PureBytes(bcs::to_bytes(&self).expect("bcs serialization failed"))
    }
}

impl MoveArg for &String {
    fn pure_bytes(self) -> PureBytes {
        self.as_str().pure_bytes()
    }
}

impl MoveArg for String {
    fn pure_bytes(self) -> PureBytes {
        self.as_str().pure_bytes()
    }
}

impl<T: MoveArgCollection> MoveArg for T {
    fn pure_bytes(self) -> PureBytes {
        self.collection_bytes()
    }
}

/// A trait which defines how collections of move arg types are serialized for move calls.
pub trait MoveArgCollection {
    /// Get the pure BCS bytes.
    fn collection_bytes(self) -> PureBytes;
}

impl<const N: usize, T: MoveArg> MoveArgCollection for [T; N] {
    fn collection_bytes(self) -> PureBytes {
        PureBytes(
            u32_as_uleb128(self.len() as u32)
                .into_iter()
                .chain(self.into_iter().flat_map(|val| val.pure_bytes().0))
                .collect(),
        )
    }
}

impl<T> MoveArgCollection for &[T]
where
    for<'a> &'a T: MoveArg,
{
    fn collection_bytes(self) -> PureBytes {
        PureBytes(
            u32_as_uleb128(self.len() as u32)
                .into_iter()
                .chain(self.iter().flat_map(|val| val.pure_bytes().0))
                .collect(),
        )
    }
}

impl<T: MoveArg> MoveArgCollection for Vec<T> {
    fn collection_bytes(self) -> PureBytes {
        PureBytes(
            u32_as_uleb128(self.len() as u32)
                .into_iter()
                .chain(self.into_iter().flat_map(|val| val.pure_bytes().0))
                .collect(),
        )
    }
}

impl<T: MoveArg> MoveArgCollection for Option<T> {
    fn collection_bytes(self) -> PureBytes {
        match self {
            Some(value) => PureBytes([&[1], &value.pure_bytes().0[..]].concat()),
            None => PureBytes(vec![0; 1]),
        }
    }
}

fn u32_as_uleb128(mut value: u32) -> Vec<u8> {
    let mut res = Vec::new();
    while value >= 0x80 {
        // Write 7 (lowest) bits of data and set the 8th bit to 1.
        let byte = (value & 0x7f) as u8;
        res.push(byte | 0x80);
        value >>= 7;
    }
    // Write the remaining bits of data and set the highest bit to 0.
    res.push(value as u8);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_bytes_are_passed_as_they_are() {
        assert_eq!(PureBytes(vec![1, 2, 3]).pure_bytes().0, [1, 2, 3]);
    }

    /// A Move `String` is a ULEB128 length followed by the UTF-8 bytes.
    #[test]
    fn strings_are_length_prefixed_utf8() {
        let expected = [4, b'i', b'o', b't', b'a'];
        let owned = "iota".to_owned();
        assert_eq!("iota".pure_bytes().0, expected);
        assert_eq!((&owned).pure_bytes().0, expected);
        assert_eq!(owned.pure_bytes().0, expected);
    }

    /// A digest is a `vector<u8>`: its length followed by its 32 bytes.
    #[test]
    fn digests_are_length_prefixed_bytes() {
        let digest = Digest::new([7; 32]);
        let expected = [vec![32], vec![7; 32]].concat();
        assert_eq!((&digest).pure_bytes().0, expected);
        assert_eq!(digest.pure_bytes().0, expected);
    }

    /// A vector is a ULEB128 length followed by its elements, whatever collection they come from.
    #[test]
    fn collections_are_length_prefixed_elements() {
        let expected = [2, 1, 0, 2, 0];
        assert_eq!([1u16, 2].pure_bytes().0, expected);
        assert_eq!([1u16, 2].as_slice().pure_bytes().0, expected);
        assert_eq!(vec![1u16, 2].pure_bytes().0, expected);
        assert_eq!(vec!["a", "bc"].pure_bytes().0, [2, 1, b'a', 2, b'b', b'c']);
    }

    #[test]
    fn options_are_a_flag_followed_by_the_value() {
        assert_eq!(Some(5u16).pure_bytes().0, [1, 5, 0]);
        assert_eq!(None::<u16>.pure_bytes().0, [0]);
    }

    /// A length of 128 or more takes more than one ULEB128 byte.
    #[test]
    fn long_vector_lengths_take_several_bytes() {
        let bytes = vec![7u8; 300].pure_bytes().0;
        assert_eq!(bytes[..2], [0xac, 0x02]);
        assert_eq!(bytes[2..], [7; 300]);
    }
}
