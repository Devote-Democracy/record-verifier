//! What both proof programs do around their statement.

use risc0_zkvm::guest::env;

/// The statement's input: its length, then postcard's bytes of it.
pub fn input<T: serde::de::DeserializeOwned>() -> T {
    let mut len = [0u32];
    env::read_slice(&mut len);
    let mut bytes = vec![0u8; len[0] as usize];
    env::read_slice(&mut bytes);
    postcard::from_bytes(&bytes).expect("the input")
}
