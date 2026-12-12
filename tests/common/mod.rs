#![allow(dead_code)]
use bitcoin_decaf::{
    SigningKey,
    rand_core::{TryCryptoRng, TryRng},
};

pub fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn scalar(i: u8) -> [u8; 56] {
    let mut b = [0; 56];
    b[0] = i;
    b
}

pub fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&scalar(i)).unwrap()
}

// p + 2 for the field prime p = 2^448 - 2^224 - 1. The field element 2 encodes a valid
// point, and this is a second 56-byte string for the same element.
pub fn two_plus_p() -> [u8; 56] {
    let mut b = [0xff; 56];
    b[..28].fill(0);
    b[0] = 1;
    b
}

// `valid` cut to `length` bytes or padded with zeros. Given a valid encoding, the result
// has nothing wrong but its length: a longer one still starts with that encoding.
pub fn resized(valid: &[u8], length: usize) -> Vec<u8> {
    let mut v = valid.to_vec();
    v.resize(length, 0);
    v
}

// Test fixtures only. A reproducible byte stream shared with reference/protocols.py.
pub struct Fixture(pub u8);
impl TryRng for Fixture {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dst {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}
impl TryCryptoRng for Fixture {}

pub struct Failed;
impl TryRng for Failed {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::io::Error::other("failed"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::io::Error::other("failed"))
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(std::io::Error::other("failed"))
    }
}
impl TryCryptoRng for Failed {}

pub const MSG: &[u8] = b"Decaf448\0cooperative signing";

pub fn vector(name: &str) -> Vec<u8> {
    let (_, value) = include_str!("../../vectors/protocols_v1.txt")
        .lines()
        .map(|line| line.split_once('=').unwrap())
        .find(|(k, _)| *k == name)
        .unwrap();
    hex(value)
}

pub fn order() -> [u8; 56] {
    let mut l = vector("key.1")[..56].to_vec();
    l[0] += 1;
    l.try_into().unwrap()
}
