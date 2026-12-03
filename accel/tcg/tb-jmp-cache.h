/*
 * The per-CPU TranslationBlock jump cache.
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef ACCEL_TCG_TB_JMP_CACHE_H
#define ACCEL_TCG_TB_JMP_CACHE_H

#include "qemu/rcu.h"
#include "accel/tcg/cpu-ops.h"
#include "exec/cpu-common.h"

#define TB_JMP_CACHE_BITS 12
#define TB_JMP_CACHE_SIZE (1 << TB_JMP_CACHE_BITS)

#define TB_FW_PAGE_SLOTS 256

/*
 * Invalidated in parallel; all accesses to 'tb' must be atomic.
 * A valid entry is read/written by a single CPU, therefore there is
 * no need for qatomic_rcu_read() and pc is always consistent with a
 * non-NULL value of 'tb'.  Strictly speaking pc is only needed for
 * CF_PCREL, but it's used always for simplicity.
 */
typedef TCGTBCPUState (*TBStateGetter)(CPUState *cpu);

#ifdef CONFIG_TCG_COMPACT_FIRMWARE_INDEX
typedef uint32_t TBFirmwareSlot;
#else
typedef TranslationBlock *TBFirmwareSlot;
#endif

typedef struct CPUJumpCache {
    struct rcu_head rcu;
    struct {
        TranslationBlock *tb;
        vaddr pc;
    } array[TB_JMP_CACHE_SIZE];
#ifndef CONFIG_USER_ONLY
    vaddr fw_base;
    size_t fw_span;
    size_t fw_npages;
    TBFirmwareSlot *fw_slots;
    /*
     * Once set, each marker stays set until teardown. Concurrent invalidators
     * independently clear all slots in a leaf before returning.
     */
    bool *fw_populated;
#ifdef CONFIG_TCG_ARM_TB_STATE
    /* Selected once on realization. Flushes clear TB entries, not this method. */
    TBStateGetter get_tb_cpu_state;
#endif
#endif
} CPUJumpCache;

/* Return the method so the caller supplies its own aggregate return slot. */
static inline TBStateGetter tcg_tb_state_getter(CPUState *cpu)
{
#if defined(CONFIG_TCG_ARM_TB_STATE) && !defined(CONFIG_USER_ONLY)
    return cpu->tb_jmp_cache->get_tb_cpu_state;
#else
    return cpu->cc->tcg_ops->get_tb_cpu_state;
#endif
}

#ifndef CONFIG_USER_ONLY
static inline bool tb_fw_contains(const CPUJumpCache *jc, vaddr pc)
{
    return pc - jc->fw_base < jc->fw_span && !(pc & 1);
}

/*
 * Full TB flushes quiesce vCPUs and TLB flushes run on the owning vCPU.
 * Physical TB invalidations can race with fills. The ordinary CF_INVALID
 * check also applies to a fill that overlaps such an invalidation.
 */
static inline void tb_fw_clear_leaf(CPUJumpCache *jc, size_t leaf)
{
    if (qatomic_load_acquire(&jc->fw_populated[leaf])) {
        size_t first = leaf * TB_FW_PAGE_SLOTS;

        for (size_t i = first; i < first + TB_FW_PAGE_SLOTS; i++) {
            qatomic_set(&jc->fw_slots[i], 0);
        }
    }
}

static inline void tb_fw_clear_all(CPUJumpCache *jc)
{
    for (size_t i = 0; i < jc->fw_npages; i++) {
        tb_fw_clear_leaf(jc, i);
    }
}

/* Retire all leaves touched by the inclusive guest virtual address range. */
static inline void tb_fw_clear_range(CPUJumpCache *jc, vaddr lo, vaddr hi)
{
    if (jc->fw_span && hi >= jc->fw_base) {
        vaddr first = MAX(lo, jc->fw_base) - jc->fw_base;
        vaddr last = MIN(hi - jc->fw_base, jc->fw_span - 1);

        if (first <= last) {
            for (size_t i = first / (2 * TB_FW_PAGE_SLOTS);
                 i <= last / (2 * TB_FW_PAGE_SLOTS); i++) {
                tb_fw_clear_leaf(jc, i);
            }
        }
    }
}
#endif

#endif /* ACCEL_TCG_TB_JMP_CACHE_H */
