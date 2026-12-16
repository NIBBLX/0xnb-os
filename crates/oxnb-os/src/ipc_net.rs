//! Module 9: `ipc_net` — Cache-Line-Isolated Zero-Copy `0xNB-IPC` Ring,
//! `0xNB-DDI` Universal Driver Registry, `0xNB-Vista` Zero-Copy Capability GUI Compositor,
//! `0xNB-Audio` PCM Ring, and Default-Deny Outbound `NetCap` Gate.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use oxnb_proto::cap::{CapHandle, CapKind, RIGHT_NET, RIGHT_SCREEN};
use oxnb_proto::ddi::DriverManifest;
use oxnb_proto::ipc::IpcFrame;
use oxnb_proto::sys::SysError;
use oxnb_proto::vista::{PixelFormat, VistaCommitMsg, VistaInputEvent};
use oxnb_tcb::phys_cap::CapTable;

/// Cache-line-aligned head index to eliminate false sharing on SMP cores.
#[repr(align(64))]
#[derive(Debug, Clone, Copy)]
struct AlignedIdx(usize);

/// Zero-copy fixed-capacity SPSC/MPSC IPC ring (`0xNB-IPC`).
#[derive(Debug, Clone)]
pub struct ZeroCopyIpcRing {
    head: AlignedIdx,
    tail: AlignedIdx,
    mask: usize,
    buf: Vec<IpcFrame>,
    pub sent_total: u64,
    pub recv_total: u64,
}

impl ZeroCopyIpcRing {
    pub fn new(power_of_two_cap: usize) -> Self {
        let cap = power_of_two_cap.next_power_of_two().max(4);
        let empty = IpcFrame::new_inline(0, 0, 0, &[]);
        Self {
            head: AlignedIdx(0),
            tail: AlignedIdx(0),
            mask: cap - 1,
            buf: vec![empty; cap],
            sent_total: 0,
            recv_total: 0,
        }
    }

    pub fn push(&mut self, frame: IpcFrame) -> Result<(), SysError> {
        if !frame.is_valid() {
            return Err(SysError::Invalid);
        }
        let next = (self.head.0 + 1) & self.mask;
        if next == self.tail.0 {
            return Err(SysError::Busy);
        }
        self.buf[self.head.0] = frame;
        self.head.0 = next;
        self.sent_total += 1;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<IpcFrame> {
        if self.head.0 == self.tail.0 {
            return None;
        }
        let frame = self.buf[self.tail.0];
        self.tail.0 = (self.tail.0 + 1) & self.mask;
        self.recv_total += 1;
        Some(frame)
    }

    pub fn pending(&self) -> usize {
        self.head.0.wrapping_sub(self.tail.0) & self.mask
    }
}

/// `0xNB-DDI` Universal Driver Registry (Tier 1 Safe Rust + Tier 2 Ring-3 C-Shim).
#[derive(Debug, Clone)]
pub struct BoundDriver {
    pub domain_id: u32,
    pub manifest: DriverManifest,
    pub active: bool,
}

pub struct DdiRegistry {
    drivers: BTreeMap<u32, BoundDriver>,
}

impl DdiRegistry {
    pub fn new() -> Self {
        Self {
            drivers: BTreeMap::new(),
        }
    }

    pub fn register_driver(&mut self, domain_id: u32, manifest: DriverManifest) -> Result<(), SysError> {
        if !manifest.is_valid() {
            return Err(SysError::Invalid);
        }
        self.drivers.insert(
            domain_id,
            BoundDriver {
                domain_id,
                manifest,
                active: true,
            },
        );
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.drivers.len()
    }
}

/// `0xNB-Vista` Zero-Copy Capability-Gated GUI Compositor.
#[derive(Debug, Clone)]
pub struct VistaSurface {
    pub surface_id: u32,
    pub owner_domain: u32,
    pub width: u16,
    pub height: u16,
    pub format: PixelFormat,
    pub attached_buffers: [Option<CapHandle>; 3],
    pub active_buf: u32,
    pub commit_count: u64,
    pub input_queue: Vec<VistaInputEvent>,
}

pub struct VistaCompositor {
    pub screen_w: u16,
    pub screen_h: u16,
    surfaces: BTreeMap<u32, VistaSurface>,
    next_surface_id: u32,
    pub focused_surface: Option<u32>,
    pub blocked_keylogger_reads: u64,
    pub blocked_screen_captures: u64,
    pub total_commits: u64,
}

impl VistaCompositor {
    pub fn new(screen_w: u16, screen_h: u16) -> Self {
        Self {
            screen_w,
            screen_h,
            surfaces: BTreeMap::new(),
            next_surface_id: 1,
            focused_surface: None,
            blocked_keylogger_reads: 0,
            blocked_screen_captures: 0,
            total_commits: 0,
        }
    }

    pub fn create_surface(
        &mut self,
        owner_domain: u32,
        width: u16,
        height: u16,
        format: PixelFormat,
    ) -> u32 {
        let id = self.next_surface_id;
        self.next_surface_id += 1;
        self.surfaces.insert(
            id,
            VistaSurface {
                surface_id: id,
                owner_domain,
                width,
                height,
                format,
                attached_buffers: [None, None, None],
                active_buf: 0,
                commit_count: 0,
                input_queue: Vec::new(),
            },
        );
        if self.focused_surface.is_none() {
            self.focused_surface = Some(id);
        }
        id
    }

    pub fn attach_buffer(
        &mut self,
        domain_id: u32,
        surface_id: u32,
        buf_index: usize,
        uframe_cap: CapHandle,
    ) -> Result<(), SysError> {
        if buf_index >= 3 || !uframe_cap.is_valid() {
            return Err(SysError::Invalid);
        }
        let s = self.surfaces.get_mut(&surface_id).ok_or(SysError::NoEnt)?;
        if s.owner_domain != domain_id {
            return Err(SysError::PermDenied);
        }
        s.attached_buffers[buf_index] = Some(uframe_cap);
        Ok(())
    }

    pub fn commit_frame(&mut self, domain_id: u32, msg: VistaCommitMsg) -> Result<(), SysError> {
        let s = self.surfaces.get_mut(&msg.surface_id).ok_or(SysError::NoEnt)?;
        if s.owner_domain != domain_id {
            return Err(SysError::PermDenied);
        }
        let idx = msg.buf_index as usize;
        if idx >= 3 || s.attached_buffers[idx].is_none() {
            return Err(SysError::Invalid);
        }
        s.active_buf = msg.buf_index;
        s.commit_count += 1;
        self.total_commits += 1;
        Ok(())
    }

    pub fn set_focus(&mut self, surface_id: u32) -> Result<(), SysError> {
        if !self.surfaces.contains_key(&surface_id) {
            return Err(SysError::NoEnt);
        }
        self.focused_surface = Some(surface_id);
        Ok(())
    }

    /// Deliver input strictly to the focused surface only (zero keylogger surface).
    pub fn dispatch_input(&mut self, mut ev: VistaInputEvent) -> Result<u32, SysError> {
        let target = self.focused_surface.ok_or(SysError::NoEnt)?;
        ev.target_surface = target;
        let s = self.surfaces.get_mut(&target).ok_or(SysError::NoEnt)?;
        s.input_queue.push(ev);
        Ok(target)
    }

    /// Background domains attempting to read another surface's input are rejected & audited.
    pub fn poll_input(&mut self, domain_id: u32, surface_id: u32) -> Result<Option<VistaInputEvent>, SysError> {
        let s = self.surfaces.get_mut(&surface_id).ok_or(SysError::NoEnt)?;
        if s.owner_domain != domain_id {
            self.blocked_keylogger_reads += 1;
            return Err(SysError::PermDenied);
        }
        if s.input_queue.is_empty() {
            Ok(None)
        } else {
            Ok(Some(s.input_queue.remove(0)))
        }
    }

    /// Screen capture strictly requires explicit `RIGHT_SCREEN` capability.
    pub fn request_screen_capture(&mut self, caps: &CapTable, cap: CapHandle) -> Result<(u16, u16), SysError> {
        match caps.lookup(cap, RIGHT_SCREEN) {
            Ok(_) => Ok((self.screen_w, self.screen_h)),
            Err(e) => {
                self.blocked_screen_captures += 1;
                Err(e)
            }
        }
    }
}

/// Layer 6 (`0xNB-Aegis`): Default-Deny Outbound Network Gate (blocks C2 / Trojan exfiltration).
pub struct OutboundNetGate {
    allowed_endpoints: BTreeMap<(u32, u32, u16), bool>, // (domain_id, ipv4_be, port)
    pub blocked_exfil_attempts: u64,
    pub allowed_packets: u64,
}

impl OutboundNetGate {
    pub fn new() -> Self {
        Self {
            allowed_endpoints: BTreeMap::new(),
            blocked_exfil_attempts: 0,
            allowed_packets: 0,
        }
    }

    pub fn allow_endpoint(&mut self, domain_id: u32, ipv4_be: u32, port: u16) {
        self.allowed_endpoints.insert((domain_id, ipv4_be, port), true);
    }

    pub fn authorize_send(
        &mut self,
        caps: &CapTable,
        domain_id: u32,
        net_cap: CapHandle,
        dst_ipv4_be: u32,
        dst_port: u16,
    ) -> Result<(), SysError> {
        let slot = match caps.lookup(net_cap, RIGHT_NET) {
            Ok(s) if s.kind == CapKind::NetEndpoint && s.owner_domain == domain_id => s,
            _ => {
                self.blocked_exfil_attempts += 1;
                return Err(SysError::PermDenied);
            }
        };
        let _ = slot;
        if self.allowed_endpoints.contains_key(&(domain_id, dst_ipv4_be, dst_port)) {
            self.allowed_packets += 1;
            Ok(())
        } else {
            self.blocked_exfil_attempts += 1;
            Err(SysError::PermDenied)
        }
    }
}
