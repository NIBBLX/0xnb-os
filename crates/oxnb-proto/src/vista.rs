//! Protocol 4: `0xNB-Vista` — Zero-Copy Capability-Gated GUI & Display Protocol.
//!
//! Clients draw into shared `UFrame` buffers and send 32-byte commit descriptors over `0xNB-IPC`.
//! Input events are routed strictly to the currently focused `SurfaceId` (blocks keyloggers).

pub const VISTA_MAGIC: u32 = 0x4E42_5653; // "NBVS"

pub const VISTA_OP_CREATE_SURFACE: u16 = 0x0101;
pub const VISTA_OP_ATTACH_BUFFER: u16 = 0x0102;
pub const VISTA_OP_COMMIT_FRAME: u16 = 0x0103;
pub const VISTA_OP_BUFFER_RELEASE: u16 = 0x0104;
pub const VISTA_OP_INPUT_EVENT: u16 = 0x0105;
pub const VISTA_OP_FOCUS_CHANGE: u16 = 0x0106;
pub const VISTA_OP_SCREEN_CAPTURE: u16 = 0x0107;
pub const VISTA_OP_CLOSE_SURFACE: u16 = 0x0108;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Argb8888 = 1,
    Xrgb8888 = 2,
    Rgb565 = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    KeyDown = 1,
    KeyUp = 2,
    PointerMove = 3,
    PointerButton = 4,
    Scroll = 5,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VistaDamageRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// 32-byte zero-copy frame commit payload carried inside an `IpcFrame`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VistaCommitMsg {
    pub surface_id: u32,
    pub buf_index: u32,
    pub damage: VistaDamageRect,
    pub timestamp_ns: u64,
    pub fence_seq: u32,
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<VistaCommitMsg>() == 32);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VistaInputEvent {
    pub target_surface: u32,
    pub kind: u8,
    pub modifiers: u8,
    pub code: u16,
    pub value: i32,
    pub x: i32,
    pub y: i32,
    pub timestamp_ns: u64,
}
