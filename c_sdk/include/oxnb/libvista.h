#ifndef OXNB_LIBVISTA_H
#define OXNB_LIBVISTA_H

/**
 * 0xNB-OS v1.0.0 — libvista C11 Zero-Copy Capability GUI ABI
 *
 * Binary-exact C11 wire definitions matching `oxnb-proto::vista` and `oxnb-proto::ipc`:
 *  - `oxnb_ipc_frame_t`:         exact 64 bytes (single x86_64 cache line)
 *  - `oxnb_vista_commit_msg_t`:  exact 32 bytes (0 padding bytes)
 *  - `oxnb_vista_input_event_t`: exact 32 bytes (focused-surface only; anti-keylogger)
 *
 * Any GUI toolkit (SDL, Qt, GTK, ImGui, or native Vulkan/WGPUsurface) can attach
 * double/triple-buffered UFrame capabilities and commit damage rects with zero copies.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OXNB_IPC_MAGIC   0x4350424Eu /* "NBPC" */
#define OXNB_IPC_VERSION 1u

typedef enum {
    OXNB_PIXFMT_ARGB8888 = 1,
    OXNB_PIXFMT_XRGB8888 = 2,
    OXNB_PIXFMT_RGBA1010102 = 3
} oxnb_pixel_format_t;

typedef enum {
    OXNB_INPUT_KEY_DOWN    = 1,
    OXNB_INPUT_KEY_UP      = 2,
    OXNB_INPUT_POINTER_MOV = 3,
    OXNB_INPUT_POINTER_BTN = 4
} oxnb_input_kind_t;

typedef struct {
    uint16_t x;
    uint16_t y;
    uint16_t w;
    uint16_t h;
} oxnb_vista_damage_rect_t;

_Static_assert(sizeof(oxnb_vista_damage_rect_t) == 8, "damage rect must be 8B");

/** Must match `oxnb_proto::vista::VistaCommitMsg` (32 bytes, zero padding). */
typedef struct {
    uint32_t surface_id;
    uint32_t buf_index;
    oxnb_vista_damage_rect_t damage;
    uint64_t timestamp_ns;
    uint32_t fence_seq;
    uint32_t flags;
} oxnb_vista_commit_msg_t;

_Static_assert(sizeof(oxnb_vista_commit_msg_t) == 32, "VistaCommitMsg must be 32B");

/** Must match `oxnb_proto::vista::VistaInputEvent` (32 bytes). */
typedef struct {
    uint32_t target_surface;
    uint8_t  kind;
    uint8_t  modifiers;
    uint16_t code;
    int32_t  value;
    int32_t  x;
    int32_t  y;
    uint32_t _pad;
    uint64_t timestamp_ns;
} oxnb_vista_input_event_t;

_Static_assert(sizeof(oxnb_vista_input_event_t) == 32, "VistaInputEvent must be 32B");

/** Must match `oxnb_proto::ipc::IpcFrame` (64 bytes, cache-line aligned). */
typedef struct __attribute__((aligned(64))) {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    uint32_t sender_domain;
    uint32_t fence_seq;
    uint8_t  inline_len;
    uint8_t  cap_count;
    uint16_t flags;
    uint32_t reserved;
    uint64_t cap_handles[2];
    uint8_t  inline_payload[24];
} oxnb_ipc_frame_t;

_Static_assert(sizeof(oxnb_ipc_frame_t) == 64, "IpcFrame must be 64B");

static inline oxnb_vista_commit_msg_t oxnb_vista_make_commit(
    uint32_t surface_id,
    uint32_t buf_index,
    uint16_t x, uint16_t y, uint16_t w, uint16_t h,
    uint32_t fence_seq,
    uint64_t timestamp_ns
) {
    oxnb_vista_commit_msg_t msg = {
        .surface_id = surface_id,
        .buf_index = buf_index,
        .damage = { .x = x, .y = y, .w = w, .h = h },
        .timestamp_ns = timestamp_ns,
        .fence_seq = fence_seq,
        .flags = 0u
    };
    return msg;
}

#ifdef __cplusplus
}
#endif

#endif /* OXNB_LIBVISTA_H */
