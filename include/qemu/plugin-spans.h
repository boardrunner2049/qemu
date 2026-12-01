/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef QEMU_PLUGIN_SPANS_H
#define QEMU_PLUGIN_SPANS_H

#include <stdbool.h>
#include <stdint.h>

typedef struct PluginArena PluginArena;
typedef struct PluginSpan PluginSpan;
/* Terminal handler. A split access reports the failing bus transaction. */
typedef void (*PluginSpanFault)(void *, uint64_t, unsigned, bool, uint64_t);

struct qemu_plugin_span_api {
    unsigned version;
    unsigned translation_page;
    unsigned host_page;
    PluginArena *(*reserve)(uint64_t, uint64_t, PluginSpanFault, void *);
    /* v2: map fresh pages once. Map/revoke synchronously invalidate the
     * current CPU's cached permissions. The host reservation (including
     * retired backing) lives until process exit. No retained DMA pointers. */
    PluginSpan *(*map)(PluginArena *, uint64_t, uint64_t);
    void (*revoke)(PluginArena *, PluginSpan *);
    /* End the TB and drain pending CPU work before the next guest instruction.
     * Call at an instruction entry, after map/revoke, with a target-mode PC. */
    void (*resume_at)(uint64_t);
    /* v3: prepare owns fresh pages while keeping guest access denied.
     * Optionally populate their host backing before execution. Activation
     * is one-shot and synchronously invalidates cached permissions. */
    PluginSpan *(*prepare)(PluginArena *, uint64_t, uint64_t, bool);
    bool (*activate)(PluginArena *, PluginSpan *);
};
#endif
