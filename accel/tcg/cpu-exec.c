/*
 *  emulator main execution loop
 *
 *  Copyright (c) 2003-2005 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "exec/fw-direct-bl.h"
#include "qemu/cutils.h"
#include "qemu/qemu-print.h"
#include "qapi/error.h"
#include "qapi/type-helpers.h"
#include "hw/core/cpu.h"
#include "accel/tcg/cpu-ops.h"
#include "accel/tcg/helper-retaddr.h"
#include "trace.h"
#include "disas/disas.h"
#include "exec/cpu-common.h"
#include "exec/cpu-interrupt.h"
#include "exec/page-protection.h"
#include "exec/mmap-lock.h"
#include "exec/translation-block.h"
#include "tcg/tcg.h"
#include "tcg/supercache.h"
#include "tcg/helper-specialize.h"
#include "accel/tcg/sc-profile.h"
#include "qemu/atomic.h"
#include "qemu/rcu.h"
#include "exec/log.h"
#include "qemu/main-loop.h"
#include "exec/icount.h"
#include "exec/replay-core.h"
#include "system/tcg.h"
#ifndef CONFIG_USER_ONLY
#include "accel/tcg/iommu.h"
#include "system/address-spaces.h"
#include "exec/tb-flush.h"
#include "qemu/units.h"
#include "system/memory.h"
#include "hw/boards.h"
#include "qemu/notify.h"
#endif
#include "exec/helper-proto-common.h"
#include "tb-jmp-cache.h"
#include "tb-hash.h"
#include "tb-context.h"
#include "tb-internal.h"
#include "internal-common.h"

#ifndef CONFIG_USER_ONLY
/* Cortex-M4 has a PMSA identity map. Its MPU and the board's FlatView can
 * still change fetch permissions or backing. Each link is valid only until
 * a TLB/mapping event. Restrict the experiment to a single vCPU so a local
 * flush retires every reader of the patched code. */
static struct {
    CPUState *cpu;
    GHashTable *slots;
    uint64_t installs;
    bool map_known;
    bool mapped;
    uint64_t base, span;
    ram_addr_t ram;
} fw_bl;

bool tcg_fw_bl_enabled(void)
{
    static gsize mode;
    if (g_once_init_enter(&mode)) {
        const char *option = g_getenv("QEMU_TB_DIRECT_BL");
        g_once_init_leave(&mode, option && !strcmp(option, "on") ? 2 : 1);
    }
    return mode == 2;
}

typedef struct {
    uint64_t base, end;
    ram_addr_t ram;
    const MemoryRegion *mr;
    bool aliases;
} FirmwareBLMap;

static bool fw_bl_find_range(Int128 start128, Int128 len128,
                             const MemoryRegion *mr, hwaddr off, void *opaque)
{
    FirmwareBLMap *map = opaque;
    uint64_t start = int128_getlo(start128), len = int128_getlo(len128);

    if (!int128_gethi(start128) && !int128_gethi(len128) && start <= map->base &&
        map->end - start < len && memory_region_is_rom((MemoryRegion *)mr)) {
        map->mr = mr;
        map->ram = memory_region_get_ram_addr((MemoryRegion *)mr) + off + map->base - start;
    }
    return false;
}

static bool fw_bl_check_alias(Int128 start128, Int128 len128,
                              const MemoryRegion *mr, hwaddr off, void *opaque)
{
    FirmwareBLMap *map = opaque;
    uint64_t start = int128_getlo(start128), len = int128_getlo(len128);
    ram_addr_t first;

    if (memory_region_get_iommu((MemoryRegion *)mr)) {
        map->aliases = true;
        return true;
    }
    if (mr->ram_block != map->mr->ram_block) {
        return false;
    }
    first = memory_region_get_ram_addr((MemoryRegion *)mr) + off;
    if (int128_gethi(start128) || int128_gethi(len128) ||
        (first <= map->ram + map->end - map->base && map->ram - MIN(map->ram, first) < len &&
         start - first != map->base - map->ram)) {
        map->aliases = true;
        return true;
    }
    return false;
}

static bool fw_bl_rom(CPUState *cpu)
{
    if (!cpu || first_cpu != cpu || CPU_NEXT(cpu) ||
        strcmp(object_get_typename(OBJECT(cpu)), "cortex-m4-arm-cpu") ||
        !cpu->tb_jmp_cache || !cpu->tb_jmp_cache->fw_span ||
        MACHINE(qdev_get_machine())->smp.max_cpus != 1) {
        return false;
    }
    if (!fw_bl.map_known) {
        CPUJumpCache *jc = cpu->tb_jmp_cache;
        FirmwareBLMap map = { .base = jc->fw_base, .end = jc->fw_base + jc->fw_span - 1 };
        WITH_RCU_READ_LOCK_GUARD() {
            FlatView *view = tcg_cpu_dispatch_flatview(cpu, 0);
            if (view) {
                flatview_for_each_range(view, fw_bl_find_range, &map);
                if (map.mr) {
                    flatview_for_each_range(view, fw_bl_check_alias, &map);
                }
            }
        }
        fw_bl.cpu = cpu;
        fw_bl.base = jc->fw_base;
        fw_bl.span = jc->fw_span;
        fw_bl.ram = map.ram;
        fw_bl.mapped = map.mr && !map.aliases;
        fw_bl.map_known = true;
    }
    return fw_bl.mapped;
}

bool tcg_fw_bl_translation(CPUState *cpu, uint64_t from, uint64_t to)
{
    return tcg_fw_bl_enabled() && fw_bl_rom(cpu) &&
           from - fw_bl.base < fw_bl.span && to - fw_bl.base < fw_bl.span;
}

void tcg_fw_bl_mapping_changed(CPUState *cpu)
{
    if (!cpu || cpu != fw_bl.cpu) {
        return;
    }
    fw_bl.map_known = false;
    if (fw_bl.slots && g_hash_table_size(fw_bl.slots)) {
        GHashTableIter it;
        gpointer key;
        qemu_thread_jit_write();
        g_hash_table_iter_init(&it, fw_bl.slots);
        while (g_hash_table_iter_next(&it, &key, NULL)) {
            uintptr_t tagged = (uintptr_t)key;
            TranslationBlock *r = (TranslationBlock *)(tagged & ~(uintptr_t)1);
            unsigned n = tagged & 1;
            uintptr_t dest = qatomic_read(&r->jmp_dest[n]);
            if (!(tb_cflags(r) & CF_INVALID) && dest && !(dest & 1)) {
                tb_unlink_jump(r, n);
            }
            g_hash_table_iter_remove(&it);
        }
        qemu_thread_jit_execute();
    }
}

void tcg_fw_bl_discard(void)
{
    /* Retire live slots before the full flush can reuse their arena. */
    tcg_fw_bl_mapping_changed(fw_bl.cpu);
}

static void fw_bl_debug_work(CPUState *cpu, run_on_cpu_data unused)
{
    tcg_fw_bl_mapping_changed(cpu);
}

void tcg_fw_bl_debug_changed(CPUState *cpu)
{
    if (tcg_fw_bl_enabled() && cpu && cpu->created) {
        if (qemu_cpu_is_self(cpu) || cpu_in_exclusive_context(cpu)) {
            tcg_fw_bl_mapping_changed(cpu);
        } else {
            async_safe_run_on_cpu(cpu, fw_bl_debug_work, RUN_ON_CPU_NULL);
        }
    }
}

static void fw_bl_breakpoint_changed(Notifier *notifier, void *data)
{
    tcg_fw_bl_debug_changed(data);
}
static Notifier fw_bl_breakpoint_notifier = { .notify = fw_bl_breakpoint_changed };

static bool fw_bl_install(CPUState *cpu, TranslationBlock *src, TranslationBlock *dst,
                          unsigned slot, uint64_t pc, bool *track)
{
    ram_addr_t r = tb_page_addr0(src), c = tb_page_addr0(dst);
    uint16_t off = src->jmp_reset_offset[slot];
    if (!tcg_fw_bl_enabled() || off == TB_JMP_OFFSET_INVALID ||
        off + FW_BL_NOP_LEN > src->tc.size ||
        memcmp((const uint8_t *)src->tc.ptr + off, FW_BL_RESET_NOP, FW_BL_NOP_LEN)) {
        return true;  /* Ordinary links keep their existing policy. */
    }
    /* Fail closed on remap or aliasing, even if two VAs now map to the
     * same physical page. Old translated records can outlive a TLB flush. */
    if (!fw_bl_rom(cpu)) {
        return false;
    }
    if (r - fw_bl.ram >= fw_bl.span || c - fw_bl.ram >= fw_bl.span ||
        pc != fw_bl.base + (c - fw_bl.ram) ||
        (!(tb_cflags(src) & CF_PCREL) &&
         (src->pc != fw_bl.base + (r - fw_bl.ram) || dst->pc != pc)) ||
        tb_page_addr1(src) != -1 || tb_page_addr1(dst) != -1 ||
        tb_cflags(src) != tb_cflags(dst) ||
        src->flags != dst->flags || src->cs_base != dst->cs_base ||
        !QTAILQ_EMPTY(&cpu->breakpoints) || cpu->singlestep_enabled ||
        qatomic_read(&one_insn_per_tb) || qemu_loglevel_mask(CPU_LOG_TB_NOCHAIN)) {
        return false;
    }
    *track = true;
    return true;
}

static void fw_bl_record(TranslationBlock *src, unsigned slot)
{
    if (!fw_bl.slots) {
        fw_bl.slots = g_hash_table_new(g_direct_hash, g_direct_equal);
    }
    g_hash_table_add(fw_bl.slots, (void *)((uintptr_t)src | slot));
    fw_bl.installs++;
}

uint64_t tcg_fw_bl_install_count(void)
{
    return fw_bl.installs;
}
#endif

/* -icount align implementation. */

typedef struct SyncClocks {
    int64_t diff_clk;
    int64_t last_cpu_icount;
    int64_t realtime_clock;
} SyncClocks;

#if !defined(CONFIG_USER_ONLY)
/* Allow the guest to have a max 3ms advance.
 * The difference between the 2 clocks could therefore
 * oscillate around 0.
 */
#define VM_CLOCK_ADVANCE 3000000
#define THRESHOLD_REDUCE 1.5
#define MAX_DELAY_PRINT_RATE 2000000000LL
#define MAX_NB_PRINTS 100

int64_t max_delay;
int64_t max_advance;

static void align_clocks(SyncClocks *sc, CPUState *cpu)
{
    int64_t cpu_icount;

    if (!icount_align_option) {
        return;
    }

    cpu_icount = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    sc->diff_clk += icount_to_ns(sc->last_cpu_icount - cpu_icount);
    sc->last_cpu_icount = cpu_icount;

    if (sc->diff_clk > VM_CLOCK_ADVANCE) {
#ifndef _WIN32
        struct timespec sleep_delay, rem_delay;
        sleep_delay.tv_sec = sc->diff_clk / 1000000000LL;
        sleep_delay.tv_nsec = sc->diff_clk % 1000000000LL;
        if (nanosleep(&sleep_delay, &rem_delay) < 0) {
            sc->diff_clk = rem_delay.tv_sec * 1000000000LL + rem_delay.tv_nsec;
        } else {
            sc->diff_clk = 0;
        }
#else
        Sleep(sc->diff_clk / SCALE_MS);
        sc->diff_clk = 0;
#endif
    }
}

static void print_delay(const SyncClocks *sc)
{
    static float threshold_delay;
    static int64_t last_realtime_clock;
    static int nb_prints;

    if (icount_align_option &&
        sc->realtime_clock - last_realtime_clock >= MAX_DELAY_PRINT_RATE &&
        nb_prints < MAX_NB_PRINTS) {
        if ((-sc->diff_clk / (float)1000000000LL > threshold_delay) ||
            (-sc->diff_clk / (float)1000000000LL <
             (threshold_delay - THRESHOLD_REDUCE))) {
            threshold_delay = (-sc->diff_clk / 1000000000LL) + 1;
            qemu_printf("Warning: The guest is now late by %.1f to %.1f seconds\n",
                        threshold_delay - 1,
                        threshold_delay);
            nb_prints++;
            last_realtime_clock = sc->realtime_clock;
        }
    }
}

static void init_delay_params(SyncClocks *sc, CPUState *cpu)
{
    if (!icount_align_option) {
        return;
    }
    sc->realtime_clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL_RT);
    sc->diff_clk = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - sc->realtime_clock;
    sc->last_cpu_icount
        = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    if (sc->diff_clk < max_delay) {
        max_delay = sc->diff_clk;
    }
    if (sc->diff_clk > max_advance) {
        max_advance = sc->diff_clk;
    }

    /* Print every 2s max if the guest is late. We limit the number
       of printed messages to NB_PRINT_MAX(currently 100) */
    print_delay(sc);
}
#else
static void align_clocks(SyncClocks *sc, const CPUState *cpu)
{
}

static void init_delay_params(SyncClocks *sc, const CPUState *cpu)
{
}
#endif /* CONFIG USER ONLY */

struct tb_desc {
    TCGTBCPUState s;
    CPUArchState *env;
    tb_page_addr_t page_addr0;
};

static bool tb_lookup_cmp(const void *p, const void *d)
{
    const TranslationBlock *tb = p;
    const struct tb_desc *desc = d;

    if ((tb_cflags(tb) & CF_PCREL || tb->pc == desc->s.pc) &&
        tb_page_addr0(tb) == desc->page_addr0 &&
        tb->cs_base == desc->s.cs_base &&
        tb->flags == desc->s.flags &&
        tb_cflags(tb) == desc->s.cflags) {
        /* check next page if needed */
        tb_page_addr_t tb_phys_page1 = tb_page_addr1(tb);
        if (tb_phys_page1 == -1) {
            return true;
        } else {
            tb_page_addr_t phys_page1;
            vaddr virt_page1;

            /*
             * We know that the first page matched, and an otherwise valid TB
             * encountered an incomplete instruction at the end of that page,
             * therefore we know that generating a new TB from the current PC
             * must also require reading from the next page -- even if the
             * second pages do not match, and therefore the resulting insn
             * is different for the new TB.  Therefore any exception raised
             * here by the faulting lookup is not premature.
             */
            virt_page1 = TARGET_PAGE_ALIGN(desc->s.pc);
            phys_page1 = get_page_addr_code(desc->env, virt_page1);
            if (tb_phys_page1 == phys_page1) {
                return true;
            }
        }
    }
    return false;
}

static TranslationBlock *tb_htable_lookup(CPUState *cpu, TCGTBCPUState s)
{
    tb_page_addr_t phys_pc;
    struct tb_desc desc;
    TranslationBlock *tb;
    uint32_t h;

    desc.s = s;
    desc.env = cpu_env(cpu);
    phys_pc = get_page_addr_code(desc.env, s.pc);
    if (phys_pc == -1) {
        return NULL;
    }
    /* The sealed index owns ordinary and deadline-limited guest keys. */
    if (unlikely(tcg_supercache_sealed())) {
        return tcg_supercache_lookup(cpu, s, phys_pc);
    }
    desc.page_addr0 = phys_pc;
    h = tb_hash_func(phys_pc, (s.cflags & CF_PCREL ? 0 : s.pc),
                     s.flags, s.cs_base, s.cflags);
    tb = qht_lookup_custom(&tb_ctx.htable, &desc, h, tb_lookup_cmp);
    if (!tb) {
        tb = tcg_supercache_lookup(cpu, s, phys_pc);
    }
    return tb;
}

#if defined(CONFIG_TCG_FIRMWARE_ENTRY_BIAS) && !defined(CONFIG_USER_ONLY)
#define TB_FW_DERIVE_ENTRY 1
#else
#define TB_FW_DERIVE_ENTRY 0
#endif

#if TB_FW_DERIVE_ENTRY
static inline TranslationBlock *tb_small_lookup(CPUJumpCache *jc, uint32_t hash,
                                              TCGTBCPUState s)
{
    TranslationBlock *tb = qatomic_read(&jc->array[hash].tb);

    if (tb && jc->array[hash].pc == s.pc && tb->cs_base == s.cs_base &&
        tb->flags == s.flags && tb_cflags(tb) == s.cflags) {
        return tb;
    }
    return NULL;
}
#endif

#ifndef CONFIG_USER_ONLY
static inline TBFirmwareSlot tb_fw_encode(TranslationBlock *tb)
{
#ifdef CONFIG_TCG_COMPACT_FIRMWARE_INDEX
    uintptr_t offset = (uintptr_t)tb - tcg_firmware_slot_bias;

    /* Foreign or distant TBs use ordinary lookup on their next visit. */
    return offset <= UINT32_MAX ? offset : 0;
#else
    return tb;
#endif
}

/* Only a nonzero slot may be dereferenced. */
static inline TranslationBlock *tb_fw_decode(TBFirmwareSlot slot)
{
#ifdef CONFIG_TCG_COMPACT_FIRMWARE_INDEX
    return (TranslationBlock *)(tcg_firmware_slot_bias + slot);
#else
    return slot;
#endif
}

/* Publish the slot before recording that this leaf needs invalidation. */
static void tb_fw_store(CPUJumpCache *jc, vaddr pc, TranslationBlock *tb)
{
    size_t index = (pc - jc->fw_base) >> 1;

#if TB_FW_DERIVE_ENTRY
    TBFirmwareSlot slot = tb_fw_encode(tb);

    if ((uintptr_t)tb->tc.ptr != tcg_firmware_entry_bias + slot) {
        slot = 0;
    }
    if (!slot) {
        uint32_t hash = tb_jmp_cache_hash_func(pc);

        /* Private entries and distant TBs retain their actual host pointer.
         * The normal invalidation paths retire this existing jump-cache slot. */
        jc->array[hash].pc = pc;
        qatomic_set(&jc->array[hash].tb, tb);
    }
    qatomic_set(&jc->fw_slots[index], slot);
#else
    qatomic_set(&jc->fw_slots[index], tb_fw_encode(tb));
#endif
    qatomic_store_release(&jc->fw_populated[index / TB_FW_PAGE_SLOTS], true);
}

#if TB_FW_DERIVE_ENTRY
static __attribute__((noinline)) TranslationBlock *
tb_fw_miss(CPUState *cpu, CPUJumpCache *jc, TCGTBCPUState s)
{
    uint32_t hash = tb_jmp_cache_hash_func(s.pc);
    TranslationBlock *tb = tb_small_lookup(jc, hash, s);

    if (!tb) {
        tb = tb_htable_lookup(cpu, s);
        if (tb && tb_cflags(tb) == s.cflags) {
            tb_fw_store(jc, s.pc, tb);
        }
    }
    return tb;
}
#endif
#endif

/**
 * tb_lookup_entry:
 * @cpu: CPU that will execute the returned translation block
 * @pc: guest PC
 * @cs_base: arch-specific value associated with translation block
 * @flags: arch-specific translation block flags
 * @cflags: CF_* flags
 *
 * Look up a translation block inside the QHT using @pc, @cs_base, @flags and
 * @cflags. Uses @cpu's tb_jmp_cache. Might cause an exception, so have a
 * longjmp destination ready.
 *
 * Returns: an existing translation block or NULL.
 */
static inline QEMU_ALWAYS_INLINE TranslationBlock *
#if TB_FW_DERIVE_ENTRY
tb_lookup_entry(CPUState *cpu, TCGTBCPUState s, const void **entry)
#else
tb_lookup(CPUState *cpu, TCGTBCPUState s)
#endif
{
    TranslationBlock *tb;
    CPUJumpCache *jc;
    uint32_t hash;

    /* we should never be trying to look up an INVALID tb */
    tcg_debug_assert(!(s.cflags & CF_INVALID));

    jc = cpu->tb_jmp_cache;
#ifndef CONFIG_USER_ONLY
    if (tb_fw_contains(jc, s.pc)) {
        size_t index = (s.pc - jc->fw_base) >> 1;
        TBFirmwareSlot slot = qatomic_read(&jc->fw_slots[index]);

        tb = tb_fw_decode(slot);
        if (likely(slot && tb->cs_base == s.cs_base && tb->flags == s.flags &&
                   tb_cflags(tb) == s.cflags)) {
#if TB_FW_DERIVE_ENTRY
            if (entry) {
                *entry = (const void *)(tcg_firmware_entry_bias + slot);
            }
            goto checked;
#else
            goto hit;
#endif
        }
#if TB_FW_DERIVE_ENTRY
        tb = tb_fw_miss(cpu, jc, s);
        goto ordinary;
#else
        tb = tb_htable_lookup(cpu, s);
        if (tb && tb_cflags(tb) == s.cflags) {
            tb_fw_store(jc, s.pc, tb);
        }
        return tb;
#endif
    }
#endif
    hash = tb_jmp_cache_hash_func(s.pc);
#if TB_FW_DERIVE_ENTRY
    tb = tb_small_lookup(jc, hash, s);
    if (likely(tb)) {
#else
    tb = qatomic_read(&jc->array[hash].tb);
    if (likely(tb &&
               jc->array[hash].pc == s.pc &&
               tb->cs_base == s.cs_base &&
               tb->flags == s.flags &&
               tb_cflags(tb) == s.cflags)) {
#endif
        goto hit;
    }

    tb = tb_htable_lookup(cpu, s);
    if (!tb || tb_cflags(tb) != s.cflags) {
#if TB_FW_DERIVE_ENTRY
        goto ordinary;
#else
        return tb;
#endif
    }

    jc->array[hash].pc = s.pc;
    qatomic_set(&jc->array[hash].tb, tb);

hit:
#if TB_FW_DERIVE_ENTRY
    if (entry) {
        *entry = tb->tc.ptr;
    }
checked:
#endif
    /*
     * As long as tb is not NULL, the contents are consistent.  Therefore,
     * the virtual PC has to match for non-CF_PCREL translations.
     */
    assert((tb_cflags(tb) & CF_PCREL) || tb->pc == s.pc);
    return tb;

#if TB_FW_DERIVE_ENTRY
ordinary:
    if (entry && tb) {
        *entry = tb->tc.ptr;
    }
    return tb;
}

static inline QEMU_ALWAYS_INLINE TranslationBlock *
tb_lookup(CPUState *cpu, TCGTBCPUState s)
{
    return tb_lookup_entry(cpu, s, NULL);
#endif
}

static void log_cpu_exec(vaddr pc, CPUState *cpu,
                         const TranslationBlock *tb)
{
    if (qemu_log_in_addr_range(pc)) {
        qemu_log_mask(CPU_LOG_EXEC,
                      "Trace %d: %p [%08" PRIx64
                      "/%016" VADDR_PRIx "/%08x/%08x] %s\n",
                      cpu->cpu_index, tb->tc.ptr, tb->cs_base, pc,
                      tb->flags, tb->cflags, lookup_symbol(pc));

        if (qemu_loglevel_mask(CPU_LOG_TB_CPU)) {
            FILE *logfile = qemu_log_trylock();
            if (logfile) {
                int flags = CPU_DUMP_CCOP;

                if (qemu_loglevel_mask(CPU_LOG_TB_FPU)) {
                    flags |= CPU_DUMP_FPU;
                }
                if (qemu_loglevel_mask(CPU_LOG_TB_VPU)) {
                    flags |= CPU_DUMP_VPU;
                }
                cpu_dump_state(cpu, logfile, flags);
                qemu_log_unlock(logfile);
            }
        }
    }
}

static bool check_for_breakpoints_slow(CPUState *cpu, vaddr pc,
                                       uint32_t *cflags)
{
    CPUBreakpoint *bp;
    bool match_page = false;

    /*
     * Singlestep overrides breakpoints.
     * This requirement is visible in the record-replay tests, where
     * we would fail to make forward progress in reverse-continue.
     *
     * TODO: gdb singlestep should only override gdb breakpoints,
     * so that one could (gdb) singlestep into the guest kernel's
     * architectural breakpoint handler.
     */
    if (cpu->singlestep_enabled) {
        return false;
    }

    QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
        /*
         * If we have an exact pc match, trigger the breakpoint.
         * Otherwise, note matches within the page.
         */
        if (pc == bp->pc) {
            bool match_bp = false;

            if (bp->flags & BP_GDB) {
                match_bp = true;
            } else if (bp->flags & BP_CPU) {
#ifdef CONFIG_USER_ONLY
                g_assert_not_reached();
#else
                const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
                assert(tcg_ops->debug_check_breakpoint);
                match_bp = tcg_ops->debug_check_breakpoint(cpu);
#endif
            }

            if (match_bp) {
                cpu->exception_index = EXCP_DEBUG;
                return true;
            }
        } else if (((pc ^ bp->pc) & TARGET_PAGE_MASK) == 0) {
            match_page = true;
        }
    }

    /*
     * Within the same page as a breakpoint, single-step,
     * returning to helper_lookup_tb_ptr after each insn looking
     * for the actual breakpoint.
     *
     * TODO: Perhaps better to record all of the TBs associated
     * with a given virtual page that contains a breakpoint, and
     * then invalidate them when a new overlapping breakpoint is
     * set on the page.  Non-overlapping TBs would not be
     * invalidated, nor would any TB need to be invalidated as
     * breakpoints are removed.
     */
    if (match_page) {
        *cflags = (*cflags & ~CF_COUNT_MASK) | CF_NO_GOTO_TB | CF_BP_PAGE | 1;
    }
    return false;
}

static inline bool check_for_breakpoints(CPUState *cpu, vaddr pc,
                                         uint32_t *cflags)
{
    return unlikely(!QTAILQ_EMPTY(&cpu->breakpoints)) &&
        check_for_breakpoints_slow(cpu, pc, cflags);
}

static inline QEMU_ALWAYS_INLINE const void *
lookup_tb_ptr_with_state(CPUState *cpu, bool proven, vaddr pc,
                         uint32_t flags, uint64_t cs_base, uintptr_t retaddr)
{
#if TB_FW_DERIVE_ENTRY
    const void *entry = NULL;
#endif
    TranslationBlock *tb;
    TCGTBCPUState s;

    /* A lookup may walk a page table in MMIO. I/O is allowed between TBs. */
    cpu->neg.can_do_io = true;
    if (proven) {
        s = (TCGTBCPUState){ .pc = pc, .flags = flags, .cs_base = cs_base };
    } else {
        s = tcg_tb_state_getter(cpu)(cpu);
    }
    s.cflags = tcg_supercache_normalize_cflags(curr_cflags(cpu));

    if (check_for_breakpoints(cpu, s.pc, &s.cflags)) {
        cpu_loop_exit(cpu);
    }

#if TB_FW_DERIVE_ENTRY
    tb = tb_lookup_entry(cpu, s, &entry);
#else
    tb = tb_lookup(cpu, s);
#endif
    if (tb == NULL) {
        if (unlikely(scp_active)) {
            scp_lookup_miss();          /* P3 miss */
        }
        return tcg_code_gen_epilogue;
    }

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(s.pc, cpu, tb);
    }

    if (unlikely(scp_active)) {
        scp_lookup_hit(cpu, tb, s.pc, proven ? retaddr : GETPC());
    }
#if TB_FW_DERIVE_ENTRY
    return entry;
#else
    return tb->tc.ptr;
#endif
}

const void *HELPER(lookup_tb_ptr)(CPUArchState *env)
{
    return lookup_tb_ptr_with_state(env_cpu(env), false, 0, 0, 0, 0);
}

#ifndef CONFIG_USER_ONLY
const void *tcg_lookup_tb_ptr_proven_state(CPUState *cpu, vaddr pc,
                                           uint32_t flags, uint64_t cs_base,
                                           uintptr_t retaddr)
{
    return lookup_tb_ptr_with_state(cpu, true, pc, flags, cs_base, retaddr);
}
#endif

/* Return the current PC from CPU, which may be cached in TB. */
static vaddr log_pc(CPUState *cpu, const TranslationBlock *tb)
{
    if (tb_cflags(tb) & CF_PCREL) {
        return cpu->cc->get_pc(cpu);
    } else {
        return tb->pc;
    }
}

/* Execute a TB, and fix up the CPU state afterwards if necessary */
/*
 * Disable CFI checks.
 * TCG creates binary blobs at runtime, with the transformed code.
 * A TB is a blob of binary code, created at runtime and called with an
 * indirect function call. Since such function did not exist at compile time,
 * the CFI runtime has no way to verify its signature and would fail.
 * TCG is not considered a security-sensitive part of QEMU so this does not
 * affect the impact of CFI in environment with high security requirements
 */
static inline TranslationBlock * QEMU_DISABLE_CFI
cpu_tb_exec(CPUState *cpu, TranslationBlock *itb, int *tb_exit)
{
    uintptr_t ret;
    TranslationBlock *last_tb;
    const void *tb_ptr = itb->tc.ptr;

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(log_pc(cpu, itb), cpu, itb);
    }

    qemu_thread_jit_execute();
    ret = tcg_qemu_tb_exec(cpu_env(cpu), tb_ptr);
    cpu->neg.can_do_io = true;
    qemu_plugin_disable_mem_helpers(cpu);
    /*
     * TODO: Delay swapping back to the read-write region of the TB
     * until we actually need to modify the TB.  The read-only copy,
     * coming from the rx region, shares the same host TLB entry as
     * the code that executed the exit_tb opcode that arrived here.
     * If we insist on touching both the RX and the RW pages, we
     * double the host TLB pressure.
     */
    last_tb = tcg_splitwx_to_rw((void *)(ret & ~TB_EXIT_MASK));
    *tb_exit = ret & TB_EXIT_MASK;
    if (unlikely(scp_active)) {
        scp_return(last_tb, *tb_exit, ret);         /* P2 */
    }
    if (unlikely(tcg_sc6_stats_active)) {
        tcg_supercache_v6_note_exit(last_tb, *tb_exit);   /* v6 Q10 */
    }
    if (unlikely(tcg_sc7_stats_active) && *tb_exit == TB_EXIT_REQUESTED) {
        tcg_supercache_note_exit_requested(last_tb);
    }

    trace_exec_tb_exit(last_tb, *tb_exit);

    if (*tb_exit > TB_EXIT_IDX1) {
        /* We didn't start executing this TB (eg because the instruction
         * counter hit zero); we must restore the guest PC to the address
         * of the start of the TB.
         */
        CPUClass *cc = cpu->cc;
        const TCGCPUOps *tcg_ops = cc->tcg_ops;

        if (tcg_ops->synchronize_from_tb) {
            tcg_ops->synchronize_from_tb(cpu, last_tb);
        } else {
            tcg_debug_assert(!(tb_cflags(last_tb) & CF_PCREL));
            assert(cc->set_pc);
            cc->set_pc(cpu, last_tb->pc);
        }
        if (qemu_loglevel_mask(CPU_LOG_EXEC)) {
            vaddr pc = log_pc(cpu, last_tb);
            if (qemu_log_in_addr_range(pc)) {
                qemu_log("Stopped execution of TB chain before %p [%016"
                         VADDR_PRIx "] %s\n",
                         last_tb->tc.ptr, pc, lookup_symbol(pc));
            }
        }
    }

    /*
     * If gdb single-step, and we haven't raised another exception,
     * raise a debug exception.  Single-step with another exception
     * is handled in cpu_handle_exception.
     */
    if (unlikely(cpu->singlestep_enabled) && cpu->exception_index == -1) {
        cpu->exception_index = EXCP_DEBUG;
        cpu_loop_exit(cpu);
    }

    return last_tb;
}


static void cpu_exec_enter(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_enter) {
        tcg_ops->cpu_exec_enter(cpu);
    }
}

static void cpu_exec_exit(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_exit) {
        tcg_ops->cpu_exec_exit(cpu);
    }
}

static void cpu_exec_longjmp_cleanup(CPUState *cpu)
{
    /* Non-buggy compilers preserve this; assert the correct value. */
    g_assert(cpu == current_cpu);

    if (unlikely(scp_active)) {
        scp_longjmp();                              /* P6 */
    }

#ifdef CONFIG_USER_ONLY
    clear_helper_retaddr();
    if (have_mmap_lock()) {
        mmap_unlock();
    }
#else
    /*
     * For softmmu, a tlb_fill fault during translation will land here,
     * and we need to release any page locks held.  In system mode we
     * have one tcg_ctx per thread, so we know it was this cpu doing
     * the translation.
     *
     * Alternative 1: Install a cleanup to be called via an exception
     * handling safe longjmp.  It seems plausible that all our hosts
     * support such a thing.  We'd have to properly register unwind info
     * for the JIT for EH, rather that just for GDB.
     *
     * Alternative 2: Set and restore cpu->jmp_env in tb_gen_code to
     * capture the cpu_loop_exit longjmp, perform the cleanup, and
     * jump again to arrive here.
     */
    if (tcg_ctx->gen_tb) {
        tb_unlock_pages(tcg_ctx->gen_tb);
        tcg_ctx->gen_tb = NULL;
    }
#endif
    if (bql_locked()) {
        bql_unlock();
    }
    assert_no_pages_locked();
}

void cpu_exec_step_atomic(CPUState *cpu)
{
    TranslationBlock *tb;
    int tb_exit;

    if (sigsetjmp(cpu->jmp_env, 0) == 0) {
        start_exclusive();
        g_assert(cpu == current_cpu);
        g_assert(!cpu->running);
        cpu->running = true;

        TCGTBCPUState s = tcg_tb_state_getter(cpu)(cpu);
        s.cflags = tcg_supercache_normalize_cflags(curr_cflags(cpu));

        /* Execute in a serial context. */
        s.cflags &= ~CF_PARALLEL;
        /* After 1 insn, return and release the exclusive lock. */
        s.cflags |= CF_NO_GOTO_TB | CF_NO_GOTO_PTR | 1;
        /*
         * No need to check_for_breakpoints here.
         * We only arrive in cpu_exec_step_atomic after beginning execution
         * of an insn that includes an atomic operation we can't handle.
         * Any breakpoint for this insn will have been recognized earlier.
         */

        tb = tb_lookup(cpu, s);
        if (tb == NULL) {
            mmap_lock();
            tb = tb_gen_code(cpu, s);
            mmap_unlock();
        }

        cpu_exec_enter(cpu);
        /* execute the generated code */
        trace_exec_tb(tb, s.pc);
        cpu_tb_exec(cpu, tb, &tb_exit);
        cpu_exec_exit(cpu);
    } else {
        cpu_exec_longjmp_cleanup(cpu);
    }

    /*
     * As we start the exclusive region before codegen we must still
     * be in the region if we longjump out of either the codegen or
     * the execution.
     */
    g_assert(cpu_in_exclusive_context(cpu));
    cpu->running = false;
    end_exclusive();
}

void tb_set_jmp_target(TranslationBlock *tb, int n, uintptr_t addr)
{
    /*
     * Get the rx view of the structure, from which we find the
     * executable code address, and tb_target_set_jmp_target can
     * produce a pc-relative displacement to jmp_target_addr[n].
     */
    const TranslationBlock *c_tb = tcg_splitwx_to_rx(tb);
    uintptr_t offset = tb->jmp_insn_offset[n];
    uintptr_t jmp_rx = (uintptr_t)tb->tc.ptr + offset;
    uintptr_t jmp_rw = jmp_rx - tcg_splitwx_diff;

    tb->jmp_target_addr[n] = addr;
    tb_target_set_jmp_target(c_tb, n, jmp_rx, jmp_rw);
}

/*
 * Patch goto_tb slot @n of @tb to @addr, the entry of @tb_next chosen by
 * tcg_supercache_chain_target: tb_next->tc.ptr, or for a trusted->trusted
 * chain the start of the destination region's entry member (its poll).
 * Unlinking never reads @addr: tb_reset_jump points the slot back at
 * tb->tc.ptr + jmp_reset_offset[n].
 */
static inline bool tb_add_jump(TranslationBlock *tb, int n,
                               TranslationBlock *tb_next, uintptr_t addr)
{
    uintptr_t old;

    qemu_thread_jit_write();
    assert(n < ARRAY_SIZE(tb->jmp_list_next));
    qemu_spin_lock(&tb_next->jmp_lock);

    /* make sure the destination TB is valid */
    if (tb_next->cflags & CF_INVALID) {
        goto out_unlock_next;
    }
    /* Atomically claim the jump destination slot only if it was NULL */
    old = qatomic_cmpxchg(&tb->jmp_dest[n], (uintptr_t)NULL,
                          (uintptr_t)tb_next);
    if (old) {
        goto out_unlock_next;
    }

    /* patch the native jump address */
    tb_set_jmp_target(tb, n, addr);

    /* add in TB jmp list */
    tb->jmp_list_next[n] = tb_next->jmp_list_head;
    tb_next->jmp_list_head = (uintptr_t)tb | n;

    qemu_spin_unlock(&tb_next->jmp_lock);

    qemu_log_mask(CPU_LOG_EXEC, "Linking TBs %p index %d -> %p\n",
                  tb->tc.ptr, n, (void *)addr);
    return true;

 out_unlock_next:
    qemu_spin_unlock(&tb_next->jmp_lock);
    return false;
}

static inline bool cpu_handle_halt(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    if (cpu->halted) {
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
        bool leave_halt = tcg_ops->cpu_exec_halt(cpu);

        if (!leave_halt) {
            return true;
        }

        cpu->halted = 0;
    }
#endif /* !CONFIG_USER_ONLY */

    return false;
}

static inline void cpu_handle_debug_exception(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    CPUWatchpoint *wp;

    if (!cpu->watchpoint_hit) {
        QTAILQ_FOREACH(wp, &cpu->watchpoints, entry) {
            wp->flags &= ~BP_WATCHPOINT_HIT;
        }
    }

    if (tcg_ops->debug_excp_handler) {
        tcg_ops->debug_excp_handler(cpu);
    }
}

static inline bool cpu_handle_exception(CPUState *cpu, int *ret)
{
    if (cpu->exception_index < 0) {
#ifndef CONFIG_USER_ONLY
        if (replay_has_exception()
            && cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0) {
            /* Execute just one insn to trigger exception pending in the log */
            cpu->cflags_next_tb = (curr_cflags(cpu) & ~CF_USE_ICOUNT)
                | CF_NOIRQ | 1;
        }
#endif
        return false;
    }

    if (cpu->exception_index >= EXCP_INTERRUPT) {
        /* exit request from the cpu execution loop */
        *ret = cpu->exception_index;
        if (*ret == EXCP_DEBUG) {
            cpu_handle_debug_exception(cpu);
        }
        cpu->exception_index = -1;
        return true;
    }

#if defined(CONFIG_USER_ONLY)
    /*
     * If user mode only, we simulate a fake exception which will be
     * handled outside the cpu execution loop.
     */
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    if (tcg_ops->fake_user_interrupt) {
        tcg_ops->fake_user_interrupt(cpu);
    }
    *ret = cpu->exception_index;
    cpu->exception_index = -1;
    return true;
#else
    if (replay_exception()) {
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

        bql_lock();
        if (unlikely(scp_active)) {
            scp_note_exception();                   /* P5 */
        }
        tcg_ops->do_interrupt(cpu);
        bql_unlock();
        cpu->exception_index = -1;

        if (unlikely(cpu->singlestep_enabled)) {
            /*
             * After processing the exception, ensure an EXCP_DEBUG is
             * raised when single-stepping so that GDB doesn't miss the
             * next instruction.
             */
            *ret = EXCP_DEBUG;
            cpu_handle_debug_exception(cpu);
            return true;
        }
    } else if (!replay_has_interrupt()) {
        /* give a chance to iothread in replay mode */
        *ret = EXCP_INTERRUPT;
        return true;
    }
#endif

    return false;
}

static inline bool icount_exit_request(CPUState *cpu)
{
    if (!icount_enabled()) {
        return false;
    }
    if (cpu->cflags_next_tb != -1 && !(cpu->cflags_next_tb & CF_USE_ICOUNT)) {
        return false;
    }
    return cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0;
}

static inline bool cpu_handle_interrupt(CPUState *cpu,
                                        TranslationBlock **last_tb)
{
    /*
     * If we have requested custom cflags with CF_NOIRQ we should
     * skip checking here. Any pending interrupts will get picked up
     * by the next TB we execute under normal cflags.
     */
    if (cpu->cflags_next_tb != -1 && cpu->cflags_next_tb & CF_NOIRQ) {
        return false;
    }

    /* Clear the interrupt flag now since we're processing
     * cpu->interrupt_request and cpu->exit_request.
     * Ensure zeroing happens before reading cpu->exit_request or
     * cpu->interrupt_request (see also smp_wmb in cpu_exit())
     */
    qatomic_set_mb(&cpu->neg.icount_decr.u16.high, 0);

    if (unlikely(qatomic_read(&cpu->interrupt_request))) {
        int interrupt_request;
        bql_lock();
        interrupt_request = cpu->interrupt_request;
        if (unlikely(cpu->singlestep_enabled & SSTEP_NOIRQ)) {
            /* Mask out external interrupts for this step. */
            interrupt_request &= ~CPU_INTERRUPT_SSTEP_MASK;
        }
        if (interrupt_request & CPU_INTERRUPT_DEBUG) {
            cpu->interrupt_request &= ~CPU_INTERRUPT_DEBUG;
            cpu->exception_index = EXCP_DEBUG;
            bql_unlock();
            return true;
        }
#if !defined(CONFIG_USER_ONLY)
        if (replay_mode == REPLAY_MODE_PLAY && !replay_has_interrupt()) {
            /* Do nothing */
        } else if (interrupt_request & CPU_INTERRUPT_HALT) {
            replay_interrupt();
            cpu->interrupt_request &= ~CPU_INTERRUPT_HALT;
            cpu->halted = 1;
            cpu->exception_index = EXCP_HLT;
            bql_unlock();
            return true;
        } else {
            const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

            if (interrupt_request & CPU_INTERRUPT_RESET) {
                replay_interrupt();
                tcg_ops->cpu_exec_reset(cpu);
                bql_unlock();
                return true;
            }

            /*
             * The target hook has 3 exit conditions:
             * False when the interrupt isn't processed,
             * True when it is, and we should restart on a new TB,
             * and via longjmp via cpu_loop_exit.
             */
            if (tcg_ops->cpu_exec_interrupt(cpu, interrupt_request)) {
                if (unlikely(scp_active)) {
                    scp_note_irq();                 /* P4 */
                }
                if (!tcg_ops->need_replay_interrupt ||
                    tcg_ops->need_replay_interrupt(interrupt_request)) {
                    replay_interrupt();
                }
                /*
                 * After processing the interrupt, ensure an EXCP_DEBUG is
                 * raised when single-stepping so that GDB doesn't miss the
                 * next instruction.
                 */
                if (unlikely(cpu->singlestep_enabled)) {
                    cpu->exception_index = EXCP_DEBUG;
                    bql_unlock();
                    return true;
                }
                cpu->exception_index = -1;
                *last_tb = NULL;
            }
            /* The target hook may have updated the 'cpu->interrupt_request';
             * reload the 'interrupt_request' value */
            interrupt_request = cpu->interrupt_request;
        }
#endif /* !CONFIG_USER_ONLY */
        if (interrupt_request & CPU_INTERRUPT_EXITTB) {
            cpu->interrupt_request &= ~CPU_INTERRUPT_EXITTB;
            /* ensure that no TB jump will be modified as
               the program flow was changed */
            *last_tb = NULL;
        }

        /* If we exit via cpu_loop_exit/longjmp it is reset in cpu_exec */
        bql_unlock();
    }

    /* Finally, check if we need to exit to the main loop.  */
    if (unlikely(qatomic_read(&cpu->exit_request)) || icount_exit_request(cpu)) {
        qatomic_set(&cpu->exit_request, 0);
        if (cpu->exception_index == -1) {
            cpu->exception_index = EXCP_INTERRUPT;
        }
        return true;
    }

    return false;
}

static inline void cpu_loop_exec_tb(CPUState *cpu, TranslationBlock *tb,
                                    vaddr pc, TranslationBlock **last_tb,
                                    int *tb_exit)
{
    trace_exec_tb(tb, pc);
    tb = cpu_tb_exec(cpu, tb, tb_exit);
    if (*tb_exit != TB_EXIT_REQUESTED) {
        *last_tb = tb;
        return;
    }

    *last_tb = NULL;
    if (cpu_loop_exit_requested(cpu)) {
        /* Something asked us to stop executing chained TBs; just
         * continue round the main loop. Whatever requested the exit
         * will also have set something else (eg exit_request or
         * interrupt_request) which will be handled by
         * cpu_handle_interrupt.  cpu_handle_interrupt will also
         * clear cpu->icount_decr.u16.high.
         */
        return;
    }

    /* Instruction counter expired.  */
    assert(icount_enabled());
#ifndef CONFIG_USER_ONLY
    /* Ensure global icount has gone forward */
    icount_update(cpu);
    /* Refill decrementer and continue execution.  */
    int32_t insns_left = MIN(0xffff, cpu->icount_budget);
    cpu->neg.icount_decr.u16.low = insns_left;
    cpu->icount_extra = cpu->icount_budget - insns_left;

    /*
     * If the next tb has more instructions than we have left to
     * execute we need to ensure we find/generate a TB with exactly
     * insns_left instructions in it.
     */
    if (insns_left > 0 && insns_left < tb->icount)  {
        assert(insns_left <= CF_COUNT_MASK);
        assert(cpu->icount_extra == 0);
        cpu->cflags_next_tb = (tb->cflags & ~CF_COUNT_MASK) | insns_left;
    }
#endif
}

#ifndef CONFIG_USER_ONLY
static uint16_t scopt_rom_halfword(vaddr pc)
{
    hwaddr offset, length = 2;
    MemoryRegion *mr = address_space_translate(&address_space_memory, pc,
                                                &offset, &length, false,
                                                MEMTXATTRS_UNSPECIFIED);
    if (!memory_region_is_rom(mr) || length != 2) {
        error_report("sealed entry 0x%" VADDR_PRIx " is not immutable mapped ROM", pc);
        exit(EXIT_FAILURE);
    }
    const uint8_t *bytes = (uint8_t *)memory_region_get_ram_ptr(mr) + offset;
    return bytes[0] | ((uint16_t)bytes[1] << 8);
}

static void scopt_sealed_singleton(CPUState *cpu, TCGTBCPUState query,
                                   FILE *trace, bool fresh)
{
    TranslationBlock *tb = tb_lookup(cpu, query);
    if (tb && fresh) {
        mmap_lock();
        tb_phys_invalidate(tb, -1);
        mmap_unlock();
        tb = NULL;
    }
    if (!tb) {
        TCGTBCPUState one = query;
        one.cflags |= CF_SCOPT_ONE_INSN;
        mmap_lock();
        tb = tb_gen_code(cpu, one);
        mmap_unlock();
    }
    if (tb->icount != 1 || tb->pc != query.pc || tb->cflags != query.cflags ||
        tb->flags != query.flags || tb->cs_base != query.cs_base ||
        tb_page_addr0(tb) == (tb_page_addr_t)-1) {
        error_report("sealed producer retained the wrong TB at 0x%" VADDR_PRIx, query.pc);
        exit(EXIT_FAILURE);
    }
    if (trace) {
        fprintf(trace, "tb %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx32
                " %" PRIx64 " %" PRIx32 " %u %u\n", (uint64_t)tb->pc,
                (uint64_t)tb_page_addr0(tb), (uint64_t)tb_page_addr1(tb),
                tb->flags, (uint64_t)tb->cs_base, tb->cflags, tb->size, tb->icount);
    }
    /* An ordinary hot TB can now be captured under the same exact key. */
    mmap_lock();
    tb_phys_invalidate(tb, -1);
    mmap_unlock();
}

/* ARM Thumb IT encodes the condition and up to four following instructions.
 * Construct only the per-PC ITSTATE reaching each of those instructions;
 * other architecture flags and the immutable mapping are the live ones. */
static void scopt_sealed_it_range(CPUState *cpu, TCGTBCPUState context,
                                  vaddr start, vaddr end, vaddr first, vaddr last)
{
    vaddr scan = MAX(start, first >= 16 ? first - 16 : 0);
    for (vaddr pc = scan; pc < last; pc += 2) {
        uint16_t insn = scopt_rom_halfword(pc);
        unsigned it = insn & 0xff;
        if ((insn & 0xff00) != 0xbf00 || !(it & 15) || (it >> 4) == 15) {
            continue;
        }
        for (vaddr next = pc + 2; it && next < last; ) {
            uint16_t op = scopt_rom_halfword(next);
            unsigned size = (op >> 11) >= 0x1d ? 4 : 2;
            if (next + size > end) {
                break;
            }
            TCGTBCPUState conditional = context;
            conditional.pc = next;
            /* target/arm/cpu.h, TBFLAG_AM32.CONDEXEC [31:24]. */
            conditional.cs_base |= (uint64_t)it << 24;
            if (next >= first) {
                scopt_sealed_singleton(cpu, conditional, NULL, true);
            }
            next += size;
            it = (it & 7) ? ((it & 0xe0) | ((it << 1) & 0x1f)) : 0;
        }
    }
}

/* Fill just the executable page reached in an additional architectural
 * context. Keep deadline-capped and ordinary TBs in the same page set;
 * MMIO replay instrumentation and IRQ suppression remain distinct keys. */
static void scopt_sealed_observed_page(CPUState *cpu, TCGTBCPUState state,
                                       TCGTBCPUState canonical, char **ranges,
                                       FILE *pages, GHashTable *seen, bool thumb_it)
{
    uint32_t flags = state.cflags & ~CF_COUNT_MASK;
    if (flags == canonical.cflags) {
        state.cflags = flags;
    } else if (state.cflags != (canonical.cflags | CF_NOIRQ | CF_MEMI_ONLY | 1)) {
        return;
    }
    state.cs_base &= ~(UINT64_C(0xff) << 24);
    if (canonical.flags == state.flags && canonical.cs_base == state.cs_base &&
        canonical.cflags == state.cflags) {
        return;
    }
    /* Capture 1 KiB of executable ROM around a newly observed context. */
    vaddr page = state.pc & ~(vaddr)1023;
    char id[96];
    snprintf(id, sizeof(id), "%" PRIx64 "/%" PRIx32 "/%" PRIx64 "/%" PRIx32,
             (uint64_t)page, state.flags, (uint64_t)state.cs_base, state.cflags);
    if (g_hash_table_contains(seen, id)) {
        return;
    }
    g_hash_table_add(seen, g_strdup(id));
    for (char **part = ranges; *part; part++) {
        unsigned long long start, end;
        if (sscanf(*part, "%llx-%llx", &start, &end) != 2) {
            abort(); /* validated before enabling the observer */
        }
        vaddr first = MAX((vaddr)start, page);
        vaddr last = MIN((vaddr)end, page + 1024);
        if (first >= last) {
            continue;
        }
        if (thumb_it) {
            scopt_sealed_it_range(cpu, state, start, end, first, last);
        }
        for (vaddr pc = first; pc < last; pc += 2) {
            state.pc = pc;
            scopt_rom_halfword(pc);
            scopt_sealed_singleton(cpu, state, NULL, true);
        }
        fprintf(pages, "%" PRIx64 " %" PRIx64 " %" PRIx32 " %" PRIx64
                " %" PRIx32 "\n", (uint64_t)first, (uint64_t)last, state.flags,
                (uint64_t)state.cs_base, state.cflags);
        fflush(pages);
    }
}

/*
 * Generate ordinary one-instruction TBs throughout immutable ROM at reset
 * or on entry to a selected live context. CF_SCOPT_ONE_INSN restricts
 * translation length without changing the recorded dispatch key. Sealed
 * replay requires the exact guest mapping and an independently verified
 * coverage certificate for these ranges.
 */
static void scopt_sealed_pretranslate(CPUState *cpu, TCGTBCPUState *context)
{
    static bool complete;
    static bool configured;
    static const char *ranges;
    static const char *trace_path;
    static bool include_it;
    static bool observe_pages;
    static FILE *page_trace;
    static char **page_ranges;
    static GHashTable *page_keys;
    static TCGTBCPUState canonical;
    static bool select_context;
    static uint32_t selected_flags;
    static uint64_t selected_cs_base;
    g_auto(GStrv) parts = NULL;
    FILE *trace;

    if (unlikely(!configured)) {
        ranges = getenv("QEMU_SCOPT_SEALED_RANGES");
        const char *requested = getenv("QEMU_SCOPT_SEALED_CONTEXT");
        const char *it = getenv("QEMU_SCOPT_SEALED_THUMB_IT");
        if (it && (strcmp(it, "1") || !ranges)) {
            error_report("QEMU_SCOPT_SEALED_THUMB_IT requires sealed capture and value 1");
            exit(EXIT_FAILURE);
        }
        include_it = it != NULL;
        const char *pages = getenv("QEMU_SCOPT_SEALED_CONTEXT_PAGES");
        if (pages && (strcmp(pages, "1") || !ranges)) {
            error_report("QEMU_SCOPT_SEALED_CONTEXT_PAGES requires sealed capture and value 1");
            exit(EXIT_FAILURE);
        }
        observe_pages = pages != NULL;
        trace_path = getenv("QEMU_SCOPT_SEALED_TRACE");
        if (requested) {
            g_auto(GStrv) fields = g_strsplit(requested, ":", 3);
            uint64_t flags;
            if (!ranges || !trace_path || g_strv_length(fields) != 2 ||
                qemu_strtou64(fields[0], NULL, 16, &flags) || flags > UINT32_MAX ||
                qemu_strtou64(fields[1], NULL, 16, &selected_cs_base)) {
                error_report("sealed producer context must be hex FLAGS:CS_BASE with ranges and trace");
                exit(EXIT_FAILURE);
            }
            selected_flags = flags;
            select_context = true;
        }
        configured = true;
    }
    if (ranges || trace_path || tcg_supercache_sealed()) {
        /* Exact guest-PC keys make the sealed direct-entry array possible.
         * This is an existing QEMU translation mode, scoped to the explicit
         * producer/replay contract. */
        context->cflags &= ~CF_PCREL;
    }
    if (complete && page_trace) {
        scopt_sealed_observed_page(cpu, *context, canonical, page_ranges,
                                   page_trace, page_keys, include_it);
    }
    if (complete || (!ranges && !trace_path)) {
        complete = true;
        return;
    }
    if (ranges && *ranges && trace_path && *trace_path &&
        tcg_supercache_loaded_max_end() && !access(trace_path, F_OK)) {
        complete = true;
        return;
    }
    if (select_context && (context->flags != selected_flags ||
                           context->cs_base != selected_cs_base ||
                           (context->cflags & CF_COUNT_MASK))) {
        return;
    }
    if (!ranges || !*ranges || !trace_path || !*trace_path ||
        cpu->cpu_index != 0 || (context->cflags & CF_COUNT_MASK) ||
        !tcg_supercache_enabled() || tcg_supercache_loaded_max_end()) {
        error_report("invalid sealed supercache producer configuration");
        exit(EXIT_FAILURE);
    }
    trace = fopen(trace_path, "wx");
    if (!trace) {
        error_report("cannot create sealed coverage trace: %s", strerror(errno));
        exit(EXIT_FAILURE);
    }
    parts = g_strsplit(ranges, ",", -1);
    fprintf(trace, "scopt-sealed-coverage-v1 %" PRIx32 " %" PRIx64
            " %" PRIx32 "\n", context->flags, (uint64_t)context->cs_base,
            context->cflags);
    if (observe_pages) {
        if (!(context->cflags & CF_USE_ICOUNT)) {
            error_report("context page coverage requires icount");
            exit(EXIT_FAILURE);
        }
        g_autofree char *path = g_strconcat(trace_path, ".pages", NULL);
        page_trace = fopen(path, "wx");
        if (!page_trace) {
            error_report("cannot create sealed page trace: %s", strerror(errno));
            exit(EXIT_FAILURE);
        }
        canonical = *context;
        page_ranges = g_strdupv(parts);
        page_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        fprintf(trace, "context-pages\n");
    }
    if (include_it) {
        if (!(context->cflags & CF_USE_ICOUNT) || (context->cs_base & (UINT64_C(0xff) << 24))) {
            error_report("Thumb IT coverage requires ordinary icount context");
            exit(EXIT_FAILURE);
        }
        fprintf(trace, "thumb-it\n");
    }
    for (char **part = parts; *part; part++) {
        unsigned long long start, end;
        char extra;

        if (sscanf(*part, "%llx-%llx%c", &start, &end, &extra) != 2 ||
            start >= end || end > UINT32_MAX || ((start | end) & 1)) {
            error_report("invalid sealed ROM range '%s'", *part);
            exit(EXIT_FAILURE);
        }
        if (include_it) {
            scopt_sealed_it_range(cpu, *context, start, end, start, end);
        }
        fprintf(trace, "range %llx %llx\n", start, end);
        for (vaddr pc = start; pc < end; pc += 2) {
            TCGTBCPUState query = *context;
            query.pc = pc;
            scopt_rom_halfword(pc);
            scopt_sealed_singleton(cpu, query, trace, select_context);
        }
    }
    if (fprintf(trace, "end\n") < 0 || fclose(trace)) {
        error_report("cannot finalize sealed coverage trace");
        exit(EXIT_FAILURE);
    }
    complete = true;
}
#endif

/* main execution loop */

static int __attribute__((noinline))
cpu_exec_loop(CPUState *cpu, SyncClocks *sc)
{
    int ret;

    /* if an exception is pending, we execute it here */
    while (!cpu_handle_exception(cpu, &ret)) {
        TranslationBlock *last_tb = NULL;
        int tb_exit = 0;

        while (!cpu_handle_interrupt(cpu, &last_tb)) {
            TranslationBlock *tb;
            TCGTBCPUState s = tcg_tb_state_getter(cpu)(cpu);
            s.cflags = cpu->cflags_next_tb;

            /*
             * When requested, use an exact setting for cflags for the next
             * execution.  This is used for icount, precise smc, and stop-
             * after-access watchpoints.  Since this request should never
             * have CF_INVALID set, -1 is a convenient invalid value that
             * does not require tcg headers for cpu_common_reset.
             */
            if (s.cflags == -1) {
                s.cflags = tcg_supercache_normalize_cflags(curr_cflags(cpu));
            } else {
                cpu->cflags_next_tb = -1;
                s.cflags = tcg_supercache_normalize_cflags(s.cflags);
#ifndef CONFIG_USER_ONLY
                if (tcg_supercache_sealed_icount() && (s.cflags & CF_COUNT_MASK) &&
                    (s.cflags & ~(CF_COUNT_MASK | CF_CLUSTER_MASK)) == CF_USE_ICOUNT) {
                    /* A one-shot deadline can use a shorter immutable TB.
                     * Do not install a link to or from that override. */
                    if (check_for_breakpoints(cpu, s.pc, &s.cflags)) {
                        break;
                    }
                    tb = tb_lookup(cpu, s);
                    if (!tb || !tb->icount || tb->icount > (s.cflags & CF_COUNT_MASK)) {
                        error_report("sealed icount deadline has no translation within its budget");
                        exit(EXIT_FAILURE);
                    }
                    if (unlikely(scp_active)) {
                        scp_dispatch(cpu, tb, s.pc);
                    }
                    cpu_loop_exec_tb(cpu, tb, s.pc, &last_tb, &tb_exit);
                    if (last_tb) {
                        tcg_supercache_loop_return(last_tb, tb_exit);
                    }
                    last_tb = NULL;
                    align_clocks(sc, cpu);
                    continue;
                }
#endif
            }

#ifndef CONFIG_USER_ONLY
            scopt_sealed_pretranslate(cpu, &s);
#endif

            if (check_for_breakpoints(cpu, s.pc, &s.cflags)) {
                break;
            }

            tb = tb_lookup(cpu, s);
            if (tb == NULL) {
                CPUJumpCache *jc;

                mmap_lock();
                tb = tb_gen_code(cpu, s);
                mmap_unlock();

                /*
                 * We add the TB in the virtual pc hash table
                 * for the fast lookup
                 */
                jc = cpu->tb_jmp_cache;
#ifndef CONFIG_USER_ONLY
                if (tb_fw_contains(jc, s.pc)) {
                    tb_fw_store(jc, s.pc, tb);
                } else
#endif
                {
                    uint32_t h = tb_jmp_cache_hash_func(s.pc);
                    jc->array[h].pc = s.pc;
                    qatomic_set(&jc->array[h].tb, tb);
                }
            }

#ifndef CONFIG_USER_ONLY
            /*
             * We don't take care of direct jumps when address mapping
             * changes in system emulation.  So it's not safe to make a
             * direct jump to a TB spanning two pages because the mapping
             * for the second page can change.
             */
            if (tb_page_addr1(tb) != -1) {
                last_tb = NULL;
            }
#endif
            /*
             * See if we can patch the calling TB.  Profile mode (scp) never
             * chains, so that every TB entry is observed.
             */
            if (last_tb && likely(!scp_active)) {
                uintptr_t addr = tcg_supercache_chain_target(last_tb, tb);

#ifndef CONFIG_USER_ONLY
                bool track = false;
                if (addr && !fw_bl_install(cpu, last_tb, tb, tb_exit, s.pc, &track)) {
                    addr = 0;
                }
#endif
                if (addr) {
                    bool installed = tb_add_jump(last_tb, tb_exit, tb, addr);
#ifndef CONFIG_USER_ONLY
                    if (installed && track) {
                        fw_bl_record(last_tb, tb_exit);
                    }
#endif

                    if (unlikely(tcg_sc7_stats_active)) {
                        tcg_supercache_note_chain_result(last_tb, tb,
                                                         installed);
                    }
                }
            }
            if (unlikely(scp_active)) {
                scp_dispatch(cpu, tb, s.pc);                /* P1 */
            }

            cpu_loop_exec_tb(cpu, tb, s.pc, &last_tb, &tb_exit);

            /* Keep last_tb only when slot tb_exit is armed.  Ordinary TBs
             * always are.  A trusted region descriptor is armed only for
             * the residual goto_tb slots of the member that exited, when
             * the cache has per-member descriptors; the legacy shared
             * descriptor, internal slots and the no-trusted-exit-chain
             * arm drop last_tb, so tb_add_jump never patches an invalid
             * or internal slot.  An armed slot whose destination is
             * another (or the same) trusted region is chained to that
             * region's +0, keeping its poll, but only when the cache is
             * loaded sealed (or with incoming-chain), the
             * no-trusted-to-trusted-chain experiment is off and the
             * destination's entry poll verified at load; otherwise
             * tcg_supercache_chain_target refuses the chain.  With
             * QEMU_SC_V7_STATS the hook also counts dispatcher returns
             * and trusted residual exits. */
            if (last_tb && tcg_supercache_loop_return(last_tb, tb_exit)) {
                last_tb = NULL;
            }

            /* Try to align the host and virtual clocks
               if the guest is in advance */
            align_clocks(sc, cpu);
        }
    }
    return ret;
}

static int cpu_exec_setjmp(CPUState *cpu, SyncClocks *sc)
{
    /* Prepare setjmp context for exception handling. */
    if (unlikely(sigsetjmp(cpu->jmp_env, 0) != 0)) {
        cpu_exec_longjmp_cleanup(cpu);
    }

    return cpu_exec_loop(cpu, sc);
}

int cpu_exec(CPUState *cpu)
{
    int ret;
    SyncClocks sc = { 0 };

    /* replay_interrupt may need current_cpu */
    current_cpu = cpu;

    if (cpu_handle_halt(cpu)) {
        return EXCP_HALTED;
    }

    RCU_READ_LOCK_GUARD();
    cpu_exec_enter(cpu);

    /*
     * Calculate difference between guest clock and host clock.
     * This delay includes the delay of the last cycle, so
     * what we have to do is sleep until it is 0. As for the
     * advance/delay we gain here, we try to fix it next time.
     */
    init_delay_params(&sc, cpu);

    ret = cpu_exec_setjmp(cpu, &sc);

    cpu_exec_exit(cpu);
    return ret;
}

bool tcg_exec_realizefn(CPUState *cpu, Error **errp)
{
    static bool tcg_target_initialized;

    if (!tcg_target_initialized) {
        /* Check mandatory TCGCPUOps handlers */
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
#ifndef CONFIG_USER_ONLY
        if (tcg_fw_bl_enabled()) {
            cpu_add_breakpoint_notifier(&fw_bl_breakpoint_notifier);
        }
        assert(tcg_ops->cpu_exec_halt);
        assert(tcg_ops->cpu_exec_interrupt);
        assert(tcg_ops->cpu_exec_reset);
        assert(tcg_ops->pointer_wrap);
#endif /* !CONFIG_USER_ONLY */
        assert(tcg_ops->translate_code);
        assert(tcg_ops->get_tb_cpu_state);
        assert(tcg_ops->mmu_index);
        tcg_ops->initialize();
        tcg_target_initialized = true;
    }

#if !defined(CONFIG_TCG_ARM_TB_STATE) || defined(CONFIG_USER_ONLY)
    const char *arm_tb_mode = g_getenv("QEMU_TCG_ARM_TB_STATE");

    if (arm_tb_mode && strcmp(arm_tb_mode, "original")) {
        error_setg(errp, "QEMU_TCG_ARM_TB_STATE=%s requires a QEMU built with "
                   "--enable-tcg-arm-tb-state and ARM system emulation", arm_tb_mode);
        return false;
    }
#endif
    cpu->tb_jmp_cache = g_new0(CPUJumpCache, 1);
#if defined(CONFIG_TCG_ARM_TB_STATE) && !defined(CONFIG_USER_ONLY)
    cpu->tb_jmp_cache->get_tb_cpu_state = cpu->cc->tcg_ops->get_tb_cpu_state;
#endif
    tlb_init(cpu);
#ifndef CONFIG_USER_ONLY
    tcg_iommu_init_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */
    /* qemu_plugin_vcpu_init_hook delayed until cpu_index assigned. */

    return true;
}

#if defined(CONFIG_TCG_ARM_TB_STATE) && !defined(CONFIG_USER_ONLY)
bool tcg_configure_arm_tb_getter(CPUState *cpu, const char *cpu_type,
                                uint64_t features, uint64_t features_offset,
                                Error **errp)
{
    return tcg_choose_arm_tb_getter(cpu_type, features, features_offset,
                                   &cpu->tb_jmp_cache->get_tb_cpu_state, errp);
}
#endif

#ifndef CONFIG_USER_ONLY
void tcg_set_thumb_jmp_range(CPUState *cs, uint64_t first, uint64_t last)
{
    CPUJumpCache *jc = cs->tb_jmp_cache;
    uint64_t base = first & ~UINT64_C(1);
    size_t span, npages;

    /*
     * At most 16 MiB of guest code: one slot per Thumb halfword.
     * Larger spans use the ordinary cache.
     */
    if (!jc || jc->fw_span || last < first || last - base >= 16 * MiB ||
        g_strcmp0(g_getenv("QEMU_TB_FIRMWARE_INDEX"), "off") == 0) {
        return;
    }
    span = last - base + 1;
    npages = DIV_ROUND_UP(span, 2 * TB_FW_PAGE_SLOTS);
    jc->fw_slots = g_try_new0(TBFirmwareSlot, npages * TB_FW_PAGE_SLOTS);
    jc->fw_populated = g_try_new0(bool, npages);
    if (!jc->fw_slots || !jc->fw_populated) {
        g_clear_pointer(&jc->fw_populated, g_free);
        g_clear_pointer(&jc->fw_slots, g_free);
        return;
    }
    jc->fw_base = base;
    jc->fw_npages = npages;
    jc->fw_span = span;
}
#endif

static void tcg_free_jmp_cache(CPUJumpCache *jc)
{
#ifndef CONFIG_USER_ONLY
    g_free(jc->fw_populated);
    g_free(jc->fw_slots);
#endif
    g_free(jc);
}

/* undo the initializations in reverse order */
void tcg_exec_unrealizefn(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    tcg_iommu_free_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */

    tlb_destroy(cpu);
    call_rcu(cpu->tb_jmp_cache, tcg_free_jmp_cache, rcu);
}
