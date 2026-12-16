//! Protocol 1: `0xNB-CAP` — 64-bit Generational Capability Handle Protocol.
//!
//! Bit layout of `CapHandle(u64)`:
//! - Bits `0..32`  (32 bits): `slot_index`
//! - Bits `32..52` (20 bits): `generation` (monotonically incremented on revoke -> blocks UAF)
//! - Bits `52..64` (12 bits): `rights_mask` (subset-only delegation enforced)

pub const RIGHT_READ: u16 = 1 << 0;
pub const RIGHT_WRITE: u16 = 1 << 1;
pub const RIGHT_EXEC: u16 = 1 << 2;
pub const RIGHT_MAP: u16 = 1 << 3;
pub const RIGHT_DMA: u16 = 1 << 4;
pub const RIGHT_IRQ: u16 = 1 << 5;
pub const RIGHT_GRANT: u16 = 1 << 6;
pub const RIGHT_REVOKE: u16 = 1 << 7;
pub const RIGHT_TRY_TX: u16 = 1 << 8;
pub const RIGHT_SCREEN: u16 = 1 << 9;
pub const RIGHT_CLIPBOARD: u16 = 1 << 10;
pub const RIGHT_NET: u16 = 1 << 11;
pub const RIGHTS_ALL: u16 = 0x0FFF;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    Empty = 0,
    UntypedFrame = 1,
    MmioRegion = 2,
    DmaBuffer = 3,
    IrqLine = 4,
    IpcRing = 5,
    FileObject = 6,
    VistaSurface = 7,
    NetEndpoint = 8,
    DriverDomain = 9,
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapHandle(pub u64);

impl CapHandle {
    pub const INVALID: Self = Self(0);

    #[inline]
    pub const fn pack(slot: u32, generation: u32, rights: u16) -> Self {
        let g = (generation as u64) & 0x000F_FFFF;
        let r = (rights as u64) & 0x0FFF;
        Self((slot as u64) | (g << 32) | (r << 52))
    }

    #[inline]
    pub const fn slot(self) -> u32 {
        (self.0 & 0xFFFF_FFFF) as u32
    }

    #[inline]
    pub const fn generation(self) -> u32 {
        ((self.0 >> 32) & 0x000F_FFFF) as u32
    }

    #[inline]
    pub const fn rights(self) -> u16 {
        ((self.0 >> 52) & 0x0FFF) as u16
    }

    #[inline]
    pub const fn has_rights(self, required: u16) -> bool {
        (self.rights() & required) == required
    }

    /// Attenuate rights (subset-only delegation; privilege escalation is impossible).
    #[inline]
    pub const fn attenuate(self, allowed_mask: u16) -> Self {
        Self::pack(self.slot(), self.generation(), self.rights() & allowed_mask)
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && self.generation() != 0
    }
}
