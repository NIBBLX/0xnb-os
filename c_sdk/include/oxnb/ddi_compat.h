#ifndef OXNB_DDI_COMPAT_H
#define OXNB_DDI_COMPAT_H

/**
 * 0xNB-OS v1.0.0 — 0xNB-DDI Legacy C / Linux Driver Compatibility Shim
 *
 * Allows existing C/Linux PCI drivers to run inside a Ring-3 IOMMU-jailed
 * 0xNB-OS Fault Domain by replacing only ~5-10 lines (ioremap -> oxnb_mmio_map,
 * dma_alloc_coherent -> oxnb_dma_alloc, request_irq -> oxnb_irq_bind).
 *
 * Security Invariants:
 *  - Every driver declares an immutable `oxnb_ddi_manifest_t` upfront.
 *  - No raw physical memory access; DMA is strictly IOMMU-isolated to UFrames.
 *  - Driver crash or watchdog overrun triggers Semisolate rollback + clean restart.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OXNB_DDI_MAGIC   0x4944424Eu /* "NBDI" */
#define OXNB_DDI_VERSION 1u

#define OXNB_RIGHT_READ   (1u << 0)
#define OXNB_RIGHT_WRITE  (1u << 1)
#define OXNB_RIGHT_DMA    (1u << 4)
#define OXNB_RIGHT_IRQ    (1u << 5)

typedef enum {
    OXNB_DEV_BLOCK   = 1,
    OXNB_DEV_NETWORK = 2,
    OXNB_DEV_DISPLAY = 3,
    OXNB_DEV_INPUT   = 4,
    OXNB_DEV_AUDIO   = 5,
    OXNB_DEV_USB     = 6
} oxnb_dev_class_t;

typedef enum {
    OXNB_TIER_NATIVE_SAFE = 1, /* Pure Rust #![forbid(unsafe_code)] driver */
    OXNB_TIER_RING3_SHIM  = 2  /* Legacy C/Linux driver in Ring-3 IOMMU sandbox */
} oxnb_driver_tier_t;

/** Must match `oxnb_proto::ddi::DriverManifest` byte-for-byte. */
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t  class_code;
    uint8_t  tier;
    uint32_t bar_mask;
    uint64_t dma_max_bytes;
    uint32_t watchdog_budget_ms;
    uint32_t requested_rights;
    uint32_t reserved;
} oxnb_ddi_manifest_t;

_Static_assert(sizeof(oxnb_ddi_manifest_t) == 40, "oxnb_ddi_manifest_t ABI mismatch");

/** Bounded MMIO BAR window capability (bounds-checked on every read/write). */
typedef struct {
    uint64_t cap_handle;
    volatile uint8_t *base;
    size_t   len;
} oxnb_mmio_bar_t;

/** IOMMU-isolated UFrame DMA buffer handle. */
typedef struct {
    uint64_t cap_handle;
    uint64_t iova;
    void    *vaddr;
    size_t   len;
} oxnb_dma_buf_t;

static inline bool oxnb_ddi_manifest_valid(const oxnb_ddi_manifest_t *m) {
    if (!m) return false;
    if (m->magic != OXNB_DDI_MAGIC || m->version != OXNB_DDI_VERSION) return false;
    if (m->watchdog_budget_ms == 0 || m->watchdog_budget_ms > 5000u) return false;
    return true;
}

static inline bool oxnb_mmio_read32(const oxnb_mmio_bar_t *bar, size_t offset, uint32_t *out) {
    if (!bar || !bar->base || !out) return false;
    if ((offset & 3u) != 0 || offset + 4u > bar->len) return false;
    *out = *(const volatile uint32_t *)(bar->base + offset);
    return true;
}

static inline bool oxnb_mmio_write32(const oxnb_mmio_bar_t *bar, size_t offset, uint32_t val) {
    if (!bar || !bar->base) return false;
    if ((offset & 3u) != 0 || offset + 4u > bar->len) return false;
    *(volatile uint32_t *)(bar->base + offset) = val;
    return true;
}

/** One-line macro to port a legacy Linux PCI driver metadata header to 0xNB-DDI. */
#define OXNB_DDI_DECLARE_LEGACY_PCI(name, vid, did, cls, dma_limit, budget_ms) \
    static const oxnb_ddi_manifest_t name = {                                  \
        .magic = OXNB_DDI_MAGIC,                                               \
        .version = OXNB_DDI_VERSION,                                           \
        .vendor_id = (vid),                                                    \
        .device_id = (did),                                                    \
        .class_code = (uint8_t)(cls),                                          \
        .tier = (uint8_t)OXNB_TIER_RING3_SHIM,                                 \
        .bar_mask = 0x1u,                                                      \
        .dma_max_bytes = (dma_limit),                                          \
        .watchdog_budget_ms = (budget_ms),                                     \
        .requested_rights = OXNB_RIGHT_DMA | OXNB_RIGHT_IRQ,                   \
        .reserved = 0u                                                         \
    }

#ifdef __cplusplus
}
#endif

#endif /* OXNB_DDI_COMPAT_H */
