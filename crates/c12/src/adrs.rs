//! 32-byte address (ADRS) in the layout the C12 verifier uses:
//!
//! ```text
//! layer(4) | tree(8) | type(4) | kp(4) | ci(4) | cp(4) | ha(4)     all big-endian
//! ```
//!
//! | type | name       | kp       | ci    | cp          | ha                          |
//! |------|------------|----------|-------|-------------|-----------------------------|
//! | 0    | WOTS_HASH  | leaf     | chain | hash step   | 0                           |
//! | 1    | WOTS_PK    | leaf     | 0     | 0           | 0                           |
//! | 2    | XMSS_TREE  | 0        | 0     | height      | node index                  |
//! | 3    | FORS_TREE  | ht leaf  | 0     | height      | (t << (A - height)) | index |
//! | 4    | FORS_ROOTS | ht leaf  | 0     | 0           | 0                           |

pub const WOTS_HASH: u32 = 0;
pub const WOTS_PK: u32 = 1;
pub const XMSS_TREE: u32 = 2;
pub const FORS_TREE: u32 = 3;
pub const FORS_ROOTS: u32 = 4;

#[inline]
pub fn adrs(layer: u32, tree: u64, typ: u32, kp: u32, ci: u32, cp: u32, ha: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[4..12].copy_from_slice(&tree.to_be_bytes());
    a[12..16].copy_from_slice(&typ.to_be_bytes());
    a[16..20].copy_from_slice(&kp.to_be_bytes());
    a[20..24].copy_from_slice(&ci.to_be_bytes());
    a[24..28].copy_from_slice(&cp.to_be_bytes());
    a[28..32].copy_from_slice(&ha.to_be_bytes());
    a
}
