/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef QEMU_PLUGIN_CAPTURE_H
#define QEMU_PLUGIN_CAPTURE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool (*PluginCaptureRegister)(void *, const char *, const uint8_t *, size_t);
struct qemu_plugin_capture_api {
    unsigned version;
    /* Instruction execution callback with synchronized registers, one vCPU.
     * Acquires BQL synchronously. Caller must exclude non-BQL RAM writers,
     * retained external pointers and non-flat guest address spaces. */
    bool (*begin)(void);
    bool (*read_ram)(uint64_t, void *, size_t);
    bool (*registers)(PluginCaptureRegister, void *);
    void (*end)(void);
};
#endif
