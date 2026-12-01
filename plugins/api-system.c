/*
 * QEMU Plugin API - System specific implementations
 *
 * This provides the APIs that have a specific system implementation
 * or are only relevant to system-mode.
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019-2025, Linaro
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qapi/error.h"
#include "migration/blocker.h"
#include "hw/boards.h"
#include "qemu/plugin-memory.h"
#include "qemu/plugin.h"

/*
 * In system mode we cannot trace the binary being executed so the
 * helpers all return NULL/0.
 */
const char *qemu_plugin_path_to_binary(void)
{
    return NULL;
}

uint64_t qemu_plugin_start_code(void)
{
    return 0;
}

uint64_t qemu_plugin_end_code(void)
{
    return 0;
}

uint64_t qemu_plugin_entry_code(void)
{
    return 0;
}

/*
 * Virtual Memory queries
 */

static __thread struct qemu_plugin_hwaddr hwaddr_info;

struct qemu_plugin_hwaddr *qemu_plugin_get_hwaddr(qemu_plugin_meminfo_t info,
                                                  uint64_t vaddr)
{
    CPUState *cpu = current_cpu;
    unsigned int mmu_idx = get_mmuidx(info);
    enum qemu_plugin_mem_rw rw = get_plugin_meminfo_rw(info);
    hwaddr_info.is_store = (rw & QEMU_PLUGIN_MEM_W) != 0;

    assert(mmu_idx < NB_MMU_MODES);

    if (!tlb_plugin_lookup(cpu, vaddr, mmu_idx,
                           hwaddr_info.is_store, &hwaddr_info)) {
        error_report("invalid use of qemu_plugin_get_hwaddr");
        return NULL;
    }

    return &hwaddr_info;
}

bool qemu_plugin_hwaddr_is_io(const struct qemu_plugin_hwaddr *haddr)
{
    return haddr->is_io;
}

uint64_t qemu_plugin_hwaddr_phys_addr(const struct qemu_plugin_hwaddr *haddr)
{
    if (haddr) {
        return haddr->phys_addr;
    }
    return 0;
}

const char *qemu_plugin_hwaddr_device_name(const struct qemu_plugin_hwaddr *h)
{
    if (h && h->is_io) {
        MemoryRegion *mr = h->mr;
        if (!mr->name) {
            unsigned maddr = (uintptr_t)mr;
            g_autofree char *temp = g_strdup_printf("anon%08x", maddr);
            return g_intern_string(temp);
        } else {
            return g_intern_string(mr->name);
        }
    } else {
        return g_intern_static_string("RAM");
    }
}

/*
 * Time control
 */
static bool has_control;
static Error *migration_blocker;

const void *qemu_plugin_request_time_control(void)
{
    if (!has_control) {
        has_control = true;
        error_setg(&migration_blocker,
                   "TCG plugin time control does not support migration");
        migrate_add_blocker(&migration_blocker, NULL);
        return &has_control;
    }
    return NULL;
}

static void advance_virtual_time__async(CPUState *cpu, run_on_cpu_data data)
{
    int64_t new_time = data.host_ulong;
    qemu_clock_advance_virtual_time(new_time);
}

void qemu_plugin_update_ns(const void *handle, int64_t new_time)
{
    if (handle == &has_control) {
        /* Need to execute out of cpu_exec, so bql can be locked. */
        async_run_on_cpu(current_cpu,
                         advance_virtual_time__async,
                         RUN_ON_CPU_HOST_ULONG(new_time));
    }
}

/* Process-lifetime data window, one vCPU, no external DMA mappings. */
#include "qemu/plugin-spans.h"
#include "exec/target_page.h"
#include "exec/cputlb.h"
#include "qemu/madvise.h"
#include "exec/cpu-common.h"
#include "system/address-spaces.h"
#include "hw/misc/unimp.h"

struct PluginArena {
    MemoryRegion background;
    MemoryRegion ram;
    AddressSpace backing;
    uint8_t *state;
    unsigned page;
    uint64_t base;
    uint64_t size;
    PluginSpanFault fault;
    void *opaque;
};

struct PluginSpan {
    PluginArena *arena;
    uint64_t offset;
    uint64_t size;
    bool active;
};

enum SpanPageState { SPAN_FRESH, SPAN_PREPARED, SPAN_LIVE, SPAN_RETIRED };

static AddressSpace *span_resolve(void *opaque, hwaddr offset, hwaddr *plen)
{
    PluginArena *arena = opaque;
    *plen = MIN(*plen, arena->page - (offset & (arena->page - 1)));
    return qatomic_read(&arena->state[offset / arena->page]) == SPAN_LIVE
           ? &arena->backing : NULL;
}

static bool span_access(void *opaque, hwaddr offset, unsigned size,
                        bool write, MemTxAttrs attrs)
{
    PluginArena *arena = opaque;
    CPUState *cpu = current_cpu;
    uint64_t pc = UINT64_MAX;

    if (cpu && cpu->mem_io_pc && cpu_restore_state(cpu, cpu->mem_io_pc)) {
        pc = cpu->cc->get_pc(cpu);
    }
    arena->fault(arena->opaque, arena->base + offset, size, write, pc);
    /* Returning would let the machine treat the access as a guest exception. */
    abort();
}

static const MemoryRegionOps span_denied = {
    .resolve_ram = span_resolve,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = { .accepts = span_access, .unaligned = true },
};

static bool span_collision(Int128 start, Int128 length, const MemoryRegion *mr,
                           hwaddr offset, void *opaque)
{
    PluginArena *arena = opaque;
    if (int128_le(int128_add(start, length), int128_make64(arena->base)) ||
        int128_ge(start, int128_make64(arena->base + arena->size))) {
        return false;
    }
    if (object_dynamic_cast(mr->owner, TYPE_UNIMPLEMENTED_DEVICE)) {
        return false;
    }
    arena->size = 0;
    return true;
}

static PluginArena *span_reserve(uint64_t base, uint64_t size,
                                 PluginSpanFault fault, void *opaque)
{
    BQL_LOCK_GUARD();
    unsigned page = qemu_target_page_size();
    PluginArena *arena;

    if (!current_cpu || CPU_NEXT(first_cpu) || !fault || !size || size > SIZE_MAX ||
        base > UINT64_MAX - size || ((base | size) & (page - 1))) {
        return NULL;
    }
    arena = g_try_new0(PluginArena, 1);
    if (!arena) {
        return NULL;
    }
    arena->base = base;
    arena->size = size;
    arena->fault = fault;
    arena->opaque = opaque;
    flatview_for_each_range(address_space_to_flatview(&address_space_memory),
                            span_collision, arena);
    if (!arena->size) {
        g_free(arena);
        return NULL;
    }
    arena->page = page;
    arena->state = g_try_malloc0_n(size / page, sizeof(*arena->state));
    if (!arena->state || !memory_region_init_ram_nomigrate(&arena->ram, NULL,
                                      "plugin-arena-ram", size, NULL)) {
        g_free(arena->state);
        g_free(arena);
        return NULL;
    }
    /* Sparse slots usually touch one base page per object. Avoid promoting
     * an entire huge page (and synchronous host compaction) on first use. */
    qemu_madvise(memory_region_get_ram_ptr(&arena->ram), size,
                 QEMU_MADV_NOHUGEPAGE);
    address_space_init(&arena->backing, &arena->ram, "plugin-private-ram");
    memory_region_init_io(&arena->background, NULL, &span_denied, arena,
                          "plugin-reservation", size);
    memory_region_add_subregion_overlap(get_system_memory(), base,
                                        &arena->background, 1);
    return arena;
}

static PluginSpan *span_prepare(PluginArena *arena, uint64_t offset,
                                uint64_t size, bool populate)
{
    unsigned page = qemu_target_page_size();
    PluginSpan *span;

    if (!arena || !size || size > arena->size || offset > arena->size - size ||
        ((offset | size) & (page - 1))) {
        return NULL;
    }
    for (uint64_t pos = offset; pos < offset + size; pos += page) {
        if (qatomic_read(&arena->state[pos / page]) != SPAN_FRESH) {
            return NULL;
        }
    }
    span = g_try_new(PluginSpan, 1);
    if (!span) {
        return NULL;
    }
    *span = (PluginSpan) { .arena = arena, .offset = offset, .size = size };
    if (populate) {
        /* Write only this span. Guest permissions remain inaccessible. */
        memset((uint8_t *)memory_region_get_ram_ptr(&arena->ram) + offset,
               0, size);
    }
    for (uint64_t pos = offset; pos < offset + size; pos += page) {
        qatomic_set(&arena->state[pos / page], SPAN_PREPARED);
    }
    return span;
}

static bool span_activate(PluginArena *arena, PluginSpan *span)
{
    if (!arena || !span || span->arena != arena || span->active) {
        return false;
    }
    for (uint64_t pos = span->offset; pos < span->offset + span->size;
         pos += arena->page) {
        qatomic_set(&arena->state[pos / arena->page], SPAN_LIVE);
    }
    span->active = true;
    tlb_flush(current_cpu);
    return true;
}

static PluginSpan *span_map(PluginArena *arena, uint64_t offset, uint64_t size)
{
    PluginSpan *span = span_prepare(arena, offset, size, false);
    if (span) {
        span_activate(arena, span);
    }
    return span;
}

static void span_revoke(PluginArena *arena, PluginSpan *span)
{
    for (uint64_t pos = span->offset; pos < span->offset + span->size;
         pos += arena->page) {
        qatomic_set(&arena->state[pos / arena->page], SPAN_RETIRED);
    }
    tlb_flush(current_cpu);
    g_free(span);
}

static void span_resume(uint64_t pc)
{
    CPUState *cpu = current_cpu;
    cpu_set_pc(cpu, pc);
    cpu->exception_index = EXCP_INTERRUPT;
    cpu_loop_exit(cpu);
}

const struct qemu_plugin_span_api *qemu_plugin_get_span_api(void)
{
    static __thread struct qemu_plugin_span_api api;
    if (!current_cpu || CPU_NEXT(first_cpu)) {
        return NULL;
    }
    api = (struct qemu_plugin_span_api) {
        3, qemu_target_page_size(), qemu_real_host_page_size(),
        span_reserve, span_map, span_revoke, span_resume,
        span_prepare, span_activate
    };
    return &api;
}

#include "qemu/plugin-capture.h"
#include "exec/gdbstub.h"

static __thread bool capture_active, capture_locked;

static bool capture_begin(void)
{
    if (!current_cpu || current_cpu != first_cpu || CPU_NEXT(first_cpu) || capture_active) {
        return false;
    }
    capture_locked = !bql_locked();
    if (capture_locked) {
        bql_lock();
    }
    capture_active = true;
    return true;
}

static bool capture_read_ram(uint64_t address, void *buffer, size_t size)
{
    if (!capture_active || address > UINT64_MAX - size || (!buffer && size)) {
        return false;
    }
    RCU_READ_LOCK_GUARD();
    while (size) {
        hwaddr offset, length = size;
        MemoryRegion *mr = address_space_translate(&address_space_memory, address,
                                &offset, &length, false, MEMTXATTRS_UNSPECIFIED);
        /* Never invoke an MMIO handler, including a denied sparse span. */
        if (!memory_region_is_ram(mr) || !length || offset > memory_region_size(mr) ||
            length > memory_region_size(mr) - offset) {
            return false;
        }
        memcpy(buffer, (uint8_t *)memory_region_get_ram_ptr(mr) + offset, length);
        buffer = (uint8_t *)buffer + length;
        address += length;
        size -= length;
    }
    return true;
}

static bool capture_registers(PluginCaptureRegister callback, void *opaque)
{
    if (!capture_active || !callback) {
        return false;
    }
    g_autoptr(GArray) descriptors = qemu_plugin_get_registers();
    g_autoptr(GByteArray) bytes = g_byte_array_new();
    if (!descriptors) {
        return false;
    }
    for (unsigned i = 0; i < descriptors->len; ++i) {
        qemu_plugin_reg_descriptor *reg = &g_array_index(descriptors, qemu_plugin_reg_descriptor, i);
        g_byte_array_set_size(bytes, 0);
        int count = qemu_plugin_read_register(reg->handle, bytes);
        if (count <= 0 || count != bytes->len ||
            !callback(opaque, reg->name, bytes->data, bytes->len)) {
            return false;
        }
    }
    return true;
}

static void capture_end(void)
{
    if (capture_active) {
        capture_active = false;
        if (capture_locked) {
            bql_unlock();
        }
    }
}

const struct qemu_plugin_capture_api *qemu_plugin_get_capture_api(void)
{
    static const struct qemu_plugin_capture_api api = {
        1, capture_begin, capture_read_ram, capture_registers, capture_end,
    };
    return &api;
}
