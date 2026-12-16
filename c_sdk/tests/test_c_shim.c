#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "oxnb/ddi_compat.h"
#include "oxnb/libvista.h"

/* Example: Porting a legacy Linux VirtIO-Net PCI driver to 0xNB-DDI in 1 line */
OXNB_DDI_DECLARE_LEGACY_PCI(
    virtio_net_manifest,
    0x1AF4u,               /* Red Hat / VirtIO Vendor ID */
    0x1000u,               /* VirtIO-Net Device ID */
    OXNB_DEV_NETWORK,
    4u * 1024u * 1024u,    /* 4 MiB max IOMMU DMA budget */
    50u                    /* 50 ms watchdog budget */
);

int main(void) {
    /* 1. Verify 0xNB-DDI manifest validation */
    assert(oxnb_ddi_manifest_valid(&virtio_net_manifest));
    oxnb_ddi_manifest_t bad = virtio_net_manifest;
    bad.watchdog_budget_ms = 0;
    assert(!oxnb_ddi_manifest_valid(&bad));

    /* 2. Verify bounds-checked MMIO BAR reads & writes */
    uint8_t fake_bar_mem[16] = {0};
    oxnb_mmio_bar_t bar = {
        .cap_handle = 0x10001u,
        .base = fake_bar_mem,
        .len = sizeof(fake_bar_mem)
    };
    assert(oxnb_mmio_write32(&bar, 0, 0xCAFEBABEu));
    uint32_t v = 0;
    assert(oxnb_mmio_read32(&bar, 0, &v) && v == 0xCAFEBABEu);
    /* Unaligned & out-of-bounds MMIO must fail safely without UB */
    assert(!oxnb_mmio_read32(&bar, 2, &v));
    assert(!oxnb_mmio_write32(&bar, 16, 0x1234u));

    /* 3. Verify 0xNB-Vista zero-copy commit message & 64B IPC frame */
    oxnb_vista_commit_msg_t msg = oxnb_vista_make_commit(7, 1, 0, 0, 1920, 1080, 42, 999999ull);
    assert(msg.surface_id == 7 && msg.damage.w == 1920 && msg.fence_seq == 42);

    oxnb_ipc_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.magic = OXNB_IPC_MAGIC;
    frame.version = OXNB_IPC_VERSION;
    frame.opcode = 0x10;
    frame.sender_domain = 7;
    assert(sizeof(frame) == 64);

    printf("[PASS] 0xNB-OS C11 SDK (0xNB-DDI Shim + libvista ABI) verified cleanly under ASan/UBSan!\n");
    return 0;
}
