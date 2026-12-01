/*
 * plugin-gen.c - TCG-related bits of plugin infrastructure
 *
 * Copyright (C) 2018, Emilio G. Cota <cota@braap.org>
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * We support instrumentation at an instruction granularity. That is,
 * if a plugin wants to instrument the memory accesses performed by a
 * particular instruction, it can just do that instead of instrumenting
 * all memory accesses. Thus, in order to do this we first have to
 * translate a TB, so that plugins can decide what/where to instrument.
 *
 * Injecting the desired instrumentation could be done with a second
 * translation pass that combined the instrumentation requests, but that
 * would be ugly and inefficient since we would decode the guest code twice.
 * Instead, during TB translation we add "plugin_cb" marker opcodes
 * for all possible instrumentation events, and then once we collect the
 * instrumentation requests from plugins, we generate code for those markers
 * or remove them if they have no requests.
 */
#include "qemu/osdep.h"
#include "exec/fw-direct-bl.h"
#include "qemu/plugin.h"
#include "qemu/log.h"
#include "tcg/tcg.h"
#include "tcg/supercache.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg/tcg-op-common.h"
#include "tcg/insn-start-words.h"
#include "exec/plugin-gen.h"
#include "exec/translator.h"
#include "exec/translation-block.h"
#include "exec/target_page.h"
#include "accel/tcg/cpu-mmu-index.h"
#include "internal-common.h"

enum plugin_gen_from {
    PLUGIN_GEN_FROM_TB,
    PLUGIN_GEN_FROM_INSN,
    PLUGIN_GEN_AFTER_INSN,
    PLUGIN_GEN_AFTER_TB,
};

uint64_t __attribute__((weak))
fastdyn_const_pc_insn_state(const DisasContextBase *db)
{
    (void)db;
    return 0;
}

bool __attribute__((weak)) fastdyn_const_pc_target_is_pc_reg(uint64_t reg)
{
    (void)reg;
    return false;
}

bool __attribute__((weak))
fastdyn_const_pc_target_eligible(uint64_t state, uint64_t source_pc,
                                uint64_t destination)
{
    (void)state;
    (void)source_pc;
    (void)destination;
    return false;
}

void __attribute__((weak))
fastdyn_const_pc_target_emit(uint64_t state, uint64_t destination,
                             uint64_t expected_page, TCGLabel *fallback)
{
    (void)state;
    (void)destination;
    (void)expected_page;
    (void)fallback;
    g_assert_not_reached();
}

void __attribute__((weak))
fastdyn_const_pc_target_emit_legacy(uint64_t destination, TCGLabel *fallback)
{
    (void)destination;
    (void)fallback;
    g_assert_not_reached();
}

static bool fastdyn_const_pc_enabled(void)
{
    static gsize initialized;
    static bool enabled;

    if (g_once_init_enter(&initialized)) {
        const char *value = g_getenv("FASTDYN_CONST_PC_CHAIN");

        enabled = value == NULL || strcmp(value, "0") != 0;
        g_once_init_leave(&initialized, 1);
    }
    return enabled;
}

static bool fastdyn_const_pc_trace_enabled(void)
{
    static gsize initialized;
    static bool enabled;

    if (g_once_init_enter(&initialized)) {
        const char *value = g_getenv("FASTDYN_CONST_PC_CHAIN_TRACE");

        enabled = value != NULL && strcmp(value, "0") != 0;
        g_once_init_leave(&initialized, 1);
    }
    return enabled;
}

/* called before finishing a TB with exit_tb, goto_tb or goto_ptr */
void plugin_gen_disable_mem_helpers(void)
{
    if (tcg_ctx->plugin_insn) {
        tcg_gen_plugin_cb(PLUGIN_GEN_AFTER_TB);
    }
}

static void gen_enable_mem_helper(struct qemu_plugin_tb *ptb,
                                  struct qemu_plugin_insn *insn)
{
    GArray *arr;
    size_t len;

    /*
     * Tracking memory accesses performed from helpers requires extra work.
     * If an instruction is emulated with helpers, we do two things:
     * (1) copy the CB descriptors, and keep track of it so that they can be
     * freed later on, and (2) point CPUState.neg.plugin_mem_cbs to the
     * descriptors, so that we can read them at run-time
     * (i.e. when the helper executes).
     * This run-time access is performed from qemu_plugin_vcpu_mem_cb.
     *
     * Note that plugin_gen_disable_mem_helpers undoes (2). Since it
     * is possible that the code we generate after the instruction is
     * dead, we also add checks before generating tb_exit etc.
     */
    if (!insn->calls_helpers) {
        return;
    }

    if (!insn->mem_cbs || !insn->mem_cbs->len) {
        insn->mem_helper = false;
        return;
    }
    insn->mem_helper = true;
    ptb->mem_helper = true;

    /*
     * TODO: It seems like we should be able to use ref/unref
     * to avoid needing to actually copy this array.
     * Alternately, perhaps we could allocate new memory adjacent
     * to the TranslationBlock itself, so that we do not have to
     * actively manage the lifetime after this.
     */
    len = insn->mem_cbs->len;
    arr = g_array_sized_new(false, false,
                            sizeof(struct qemu_plugin_dyn_cb), len);
    g_array_append_vals(arr, insn->mem_cbs->data, len);
    qemu_plugin_add_dyn_cb_arr(arr);

    tcg_gen_st_ptr(tcg_constant_ptr((intptr_t)arr), tcg_env,
                   offsetof(CPUState, neg.plugin_mem_cbs) - sizeof(CPUState));
}

static void gen_disable_mem_helper(void)
{
    tcg_gen_st_ptr(tcg_constant_ptr(0), tcg_env,
                   offsetof(CPUState, neg.plugin_mem_cbs) - sizeof(CPUState));
}

static TCGv_i32 gen_cpu_index(void)
{
    /*
     * Optimize when we run with a single vcpu. All values using cpu_index,
     * including scoreboard index, will be optimized out.
     * User-mode calls tb_flush when setting this flag. In system-mode, all
     * vcpus are created before generating code.
     */
    if (!tcg_cflags_has(current_cpu, CF_PARALLEL)) {
        return tcg_constant_i32(current_cpu->cpu_index);
    }
    TCGv_i32 cpu_index = tcg_temp_ebb_new_i32();
    tcg_gen_ld_i32(cpu_index, tcg_env,
                   offsetof(CPUState, cpu_index) - sizeof(CPUState));
    return cpu_index;
}

static void gen_udata_cb(struct qemu_plugin_regular_cb *cb)
{
    TCGv_i32 cpu_index = gen_cpu_index();
    tcg_gen_call2(cb->f.vcpu_udata, cb->info, NULL,
                  tcgv_i32_temp(cpu_index),
                  tcgv_ptr_temp(tcg_constant_ptr(cb->userp)));

    tcg_temp_free_i32(cpu_index);
	//Take input from user if they plan to disturb CF
	if (cb->rw & QEMU_PLUGIN_CB_RW_CFI) {
		tcg_gen_exit_tb(NULL, 0);
	}
}

static TCGv_ptr gen_plugin_u64_ptr(qemu_plugin_u64 entry)
{
    TCGv_ptr ptr = tcg_temp_ebb_new_ptr();

    GArray *arr = entry.score->data;
    char *base_ptr = arr->data + entry.offset;
    size_t entry_size = g_array_get_element_size(arr);

    TCGv_i32 cpu_index = gen_cpu_index();
    tcg_gen_muli_i32(cpu_index, cpu_index, entry_size);
    tcg_gen_ext_i32_ptr(ptr, cpu_index);
    tcg_temp_free_i32(cpu_index);
    tcg_gen_addi_ptr(ptr, ptr, (intptr_t) base_ptr);

    return ptr;
}

static TCGCond plugin_cond_to_tcgcond(enum qemu_plugin_cond cond)
{
    switch (cond) {
    case QEMU_PLUGIN_COND_EQ:
        return TCG_COND_EQ;
    case QEMU_PLUGIN_COND_NE:
        return TCG_COND_NE;
    case QEMU_PLUGIN_COND_LT:
        return TCG_COND_LTU;
    case QEMU_PLUGIN_COND_LE:
        return TCG_COND_LEU;
    case QEMU_PLUGIN_COND_GT:
        return TCG_COND_GTU;
    case QEMU_PLUGIN_COND_GE:
        return TCG_COND_GEU;
    default:
        /* ALWAYS and NEVER conditions should never reach */
        g_assert_not_reached();
    }
}

static void gen_udata_cond_cb(struct qemu_plugin_conditional_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_temp_ebb_new_i64();
    TCGLabel *after_cb = gen_new_label();

    /* Condition should be negated, as calling the cb is the "else" path */
    TCGCond cond = tcg_invert_cond(plugin_cond_to_tcgcond(cb->cond));

    tcg_gen_ld_i64(val, ptr, 0);
    tcg_gen_brcondi_i64(cond, val, cb->imm, after_cb);
    TCGv_i32 cpu_index = gen_cpu_index();
    tcg_gen_call2(cb->f.vcpu_udata, cb->info, NULL,
                  tcgv_i32_temp(cpu_index),
                  tcgv_ptr_temp(tcg_constant_ptr(cb->userp)));
    tcg_temp_free_i32(cpu_index);
    gen_set_label(after_cb);

    tcg_temp_free_i64(val);
    tcg_temp_free_ptr(ptr);
}

static void gen_inline_add_u64_cb(struct qemu_plugin_inline_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_temp_ebb_new_i64();

    tcg_gen_ld_i64(val, ptr, 0);
    tcg_gen_addi_i64(val, val, cb->imm);
    tcg_gen_st_i64(val, ptr, 0);

    tcg_temp_free_i64(val);
    tcg_temp_free_ptr(ptr);
}

static void gen_inline_store_u64_cb(struct qemu_plugin_inline_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_constant_i64(cb->imm);

    tcg_gen_st_i64(val, ptr, 0);

    tcg_temp_free_ptr(ptr);
}

static void gen_mem_cb(struct qemu_plugin_regular_cb *cb,
                       qemu_plugin_meminfo_t meminfo, TCGv_i64 addr)
{
    TCGv_i32 cpu_index = gen_cpu_index();
    tcg_gen_call4(cb->f.vcpu_mem, cb->info, NULL,
                  tcgv_i32_temp(cpu_index),
                  tcgv_i32_temp(tcg_constant_i32(meminfo)),
                  tcgv_i64_temp(addr),
                  tcgv_ptr_temp(tcg_constant_ptr(cb->userp)));
    tcg_temp_free_i32(cpu_index);
}

typedef enum {
    VALUE_IMMEDIATE, // existing: value is immediate
    VALUE_REGISTER,  // new: value comes from another register (e.g., r3)
    VALUE_DEREF      // new: value is loaded from the memory address held in r3
} ValueType;

typedef enum {
    TARGET_REGISTER,
    TARGET_MEMORY,
	TARGET_DEREF
} TargetType;

typedef struct {
    unsigned long update_point;
    TargetType type; // TARGET_REGISTER or TARGET_MEMORY

    union {
        int reg_num;          // if TARGET_REGISTER
        unsigned long addr;   // if TARGET_MEMORY
    } target;

    ValueType value_type;

    union {
        unsigned long imm; // VALUE_IMMEDIATE
        int reg_num;       // VALUE_REGISTER and VALUE_DEREF (source register)
    } value;
} UpdateEntry;
void update_reg(int reg, uint64_t target);
void update_reg_reg(int reg, int source);
void load_reg_from_mem(int reg, int source);
void store_reg_to_mem(int reg, int destination);
void load_io(uint8_t * addr, int reg);
void store_io(uint8_t * addr, int reg);
void return_from_runtime(void);

void __attribute__((weak)) update_reg(int reg, uint64_t target) {}
void __attribute__((weak)) update_reg_reg(int reg, int source) {}
void __attribute__((weak)) load_reg_from_mem(int reg, int source) {}
void __attribute__((weak)) store_reg_to_mem(int reg, int destination) {}
void __attribute__((weak)) load_io(uint8_t * addr, int reg) {}
void __attribute__((weak)) store_io(uint8_t * addr, int reg) {}
void __attribute__((weak)) return_from_runtime(void) {}
void gen_inline_update_pc_cb(struct qemu_plugin_inline_cb *cb);
void gen_inline_update_pc_cb(struct qemu_plugin_inline_cb *cb) {
	UpdateEntry * entry = cb->entry.data;
	if (entry==NULL) {
			//This si reutrn form runtime
			return_from_runtime();
			return;
	} 
	switch (entry->value_type) {
 	   case VALUE_IMMEDIATE:
			update_reg(entry->target.reg_num, entry->value.imm);
        	break;
	    case VALUE_REGISTER:
			if (entry->type == TARGET_DEREF) {
				store_reg_to_mem(entry->value.reg_num, entry->target.reg_num);
			} else {
				update_reg_reg(entry->target.reg_num, entry->value.reg_num);
			}
        	break;
	    case VALUE_DEREF:
			if (entry->type == TARGET_REGISTER) {
				load_reg_from_mem(entry->target.reg_num, entry->value.reg_num);
			}
        	break;
	}
}

static bool fastdyn_const_pc_cb_is_safe(const struct qemu_plugin_dyn_cb *cb)
{
    switch (cb->type) {
    case PLUGIN_CB_INLINE_ADD_U64:
    case PLUGIN_CB_INLINE_STORE_U64:
    case PLUGIN_CB_INLINE_LOG_REG:
        return true;
    case PLUGIN_CB_INLINE_UPDATE_REG:
    case PLUGIN_CB_INLINE_CONST_REG:
        return !fastdyn_const_pc_target_is_pc_reg(cb->inline_insn.imm);
    default:
        return false;
    }
}

static bool fastdyn_const_pc_prefix_is_safe(struct qemu_plugin_tb *plugin_tb,
                                            int insn_idx, int cb_idx)
{
    const GArray *cbs = plugin_tb->cbs;

    for (int i = 0, n = cbs ? cbs->len : 0; i < n; i++) {
        if (!fastdyn_const_pc_cb_is_safe(
                &g_array_index(cbs, struct qemu_plugin_dyn_cb, i))) {
            return false;
        }
    }

    for (int i = 0; i <= insn_idx; i++) {
        struct qemu_plugin_insn *insn =
            g_ptr_array_index(plugin_tb->insns, i);
        int limit;

        if (i < insn_idx && insn->mem_cbs && insn->mem_cbs->len) {
            return false;
        }
        cbs = insn->insn_cbs;
        limit = i == insn_idx ? cb_idx : (cbs ? cbs->len : 0);
        for (int j = 0; j < limit; j++) {
            if (!fastdyn_const_pc_cb_is_safe(
                    &g_array_index(cbs, struct qemu_plugin_dyn_cb, j))) {
                return false;
            }
        }
    }
    return true;
}

static bool fastdyn_const_pc_has_later_legacy_pc(
    const struct qemu_plugin_insn *insn, int cb_idx)
{
    const GArray *cbs = insn->insn_cbs;

    for (int i = cb_idx + 1, n = cbs ? cbs->len : 0; i < n; i++) {
        const struct qemu_plugin_dyn_cb *cb =
            &g_array_index(cbs, struct qemu_plugin_dyn_cb, i);

        if (cb->type == PLUGIN_CB_INLINE_UPDATE_REG &&
            fastdyn_const_pc_target_is_pc_reg(cb->inline_insn.imm)) {
            return true;
        }
    }
    return false;
}

static bool fastdyn_try_const_pc(struct qemu_plugin_inline_cb *cb,
                                 struct qemu_plugin_tb *plugin_tb,
                                 struct qemu_plugin_insn *insn,
                                 int insn_idx, int cb_idx,
                                 const char **fallback_reason)
{
    DisasContextBase *db = (DisasContextBase *)tcg_ctx->plugin_db;
    uint64_t destination = cb->entry.offset;
    uint64_t state;
    TCGLabel *fallback = NULL;
    int slot;

    if (!fastdyn_const_pc_target_is_pc_reg(cb->imm)) {
        *fallback_reason = "not-target-pc";
        return false;
    }
    if (!fastdyn_const_pc_enabled()) {
        *fallback_reason = "disabled";
        return false;
    }
    if (plugin_tb == NULL || insn == NULL) {
        *fallback_reason = "missing-instruction-context";
        return false;
    }
    if (tcg_ctx->fastdyn_const_pc_promoted) {
        *fallback_reason = "redirect-already-promoted";
        return false;
    }
    state = insn->fastdyn_const_pc_state;
    if (!fastdyn_const_pc_target_eligible(state, insn->vaddr, destination)) {
        *fallback_reason = "target-state-or-address";
        return false;
    }
    if (db->pc_next <= db->pc_first ||
        !translator_is_same_page(db, db->pc_next - 1)) {
        *fallback_reason = "multi-page-source";
        return false;
    }
    if (!translator_use_goto_tb(db, destination)) {
        *fallback_reason = "chaining-disabled-or-cross-page";
        return false;
    }
    if (!fastdyn_const_pc_prefix_is_safe(plugin_tb, insn_idx, cb_idx)) {
        *fallback_reason = "callback-overlap";
        return false;
    }
    if (fastdyn_const_pc_has_later_legacy_pc(insn, cb_idx)) {
        *fallback_reason = "legacy-pc-overlap";
        return false;
    }
    slot = tcg_get_unused_goto_tb_slot();
    if (slot < 0) {
        *fallback_reason = "no-exit-slot";
        return false;
    }

    if (state & FASTDYN_CONST_PC_NEEDS_PAGE_GUARD) {
        fallback = gen_new_label();
    }
    fastdyn_const_pc_target_emit(state, destination,
                                 destination & TARGET_PAGE_MASK, fallback);
    gen_disable_mem_helper();
    translator_set_can_do_io(true);
    tcg_gen_goto_tb_plugin(slot);
    tcg_gen_exit_tb(tcg_ctx->gen_tb, slot);
    if (fallback) {
        fastdyn_const_pc_target_emit_legacy(destination, fallback);
    }
    tcg_ctx->fastdyn_const_pc_promoted = true;
    if (fastdyn_const_pc_trace_enabled()) {
        fprintf(stderr,
                "fastdyn-const-pc: promoted source=0x%" PRIx64
                " destination=0x%" PRIx64 " slot=%d\n",
                insn->vaddr, destination, slot);
    }
    return true;
}

//TODO:
typedef struct {
    uint8_t *buffer;  // Pointer to the buffer
    uint16_t index;     // Current index into the buffer
} Buffy;

extern void log_reg(uint8_t * buffer, uint16_t * index, void *consumer_index, int reg);
void gen_inline_log_reg_cb(struct qemu_plugin_inline_cb *cb);
void gen_inline_log_reg_cb(struct qemu_plugin_inline_cb *cb) {
	Buffy * buf = (Buffy*)(cb->entry.offset);
	log_reg(buf->buffer, &buf->index, cb->entry.data, cb->imm);
}

void gen_inline_store_io_cb(struct qemu_plugin_inline_cb *cb);
void gen_inline_store_io_cb(struct qemu_plugin_inline_cb *cb) {
	//TODO: Little divergence, let's send the absoluute address instead of doing addition inside the store_io
    store_io((void *)cb->entry.offset, cb->imm);
}

void gen_inline_load_io_cb(struct qemu_plugin_inline_cb *cb);
void gen_inline_load_io_cb(struct qemu_plugin_inline_cb *cb) {
    //TODO: Little divergence, let's send the absoluute address instead of doing addition inside the store_io
    load_io((void *)cb->entry.offset, cb->imm);
}

extern void *gpa2hva(MemoryRegion **p_mr, hwaddr addr, uint64_t size, Error **errp);
unsigned long long get_gpa2hva(unsigned long long addr);
unsigned long long get_gpa2hva(unsigned long long addr) {
    Error *local_err = NULL;
    MemoryRegion *mr = NULL;
    void *ptr;

    ptr = gpa2hva(&mr, addr, 1, &local_err);
	return (unsigned long long) ptr;

}
void gen_inline_update_mem_cb(struct qemu_plugin_inline_cb *cb);
void gen_inline_update_mem_cb(struct qemu_plugin_inline_cb *cb) {
	unsigned long long addr= get_gpa2hva(cb->imm);
	int value = cb->entry.offset;

	TCGv_ptr ptr = tcg_constant_ptr((intptr_t)addr);
	TCGv_i32 val = tcg_constant_i32(value & 0xFF);


    // Emit a store of a single byte (8 bits)
    tcg_gen_st8_i32(val, ptr, 0);

    // Free the temporaries
    tcg_temp_free_ptr(ptr);
    tcg_temp_free_i32(val);
}

static void inject_cb_with_context(struct qemu_plugin_dyn_cb *cb,
                                   struct qemu_plugin_tb *plugin_tb,
                                   struct qemu_plugin_insn *insn,
                                   int insn_idx, int cb_idx)

{
    switch (cb->type) {
    case PLUGIN_CB_REGULAR:
        gen_udata_cb(&cb->regular);
        break;
    case PLUGIN_CB_COND:
        gen_udata_cond_cb(&cb->cond);
        break;
    case PLUGIN_CB_INLINE_ADD_U64:
        gen_inline_add_u64_cb(&cb->inline_insn);
        break;
    case PLUGIN_CB_INLINE_STORE_U64:
        gen_inline_store_u64_cb(&cb->inline_insn);
        break;
	case PLUGIN_CB_INLINE_UPDATE_REG:
		gen_inline_update_pc_cb(&cb->inline_insn);
		break;
	case PLUGIN_CB_INLINE_CONST_REG:
	{
		const char *fallback_reason = "unknown";

		if (!fastdyn_try_const_pc(&cb->inline_insn, plugin_tb, insn,
		                           insn_idx, cb_idx, &fallback_reason)) {
			if (fastdyn_const_pc_trace_enabled() &&
			    fastdyn_const_pc_target_is_pc_reg(cb->inline_insn.imm)) {
				fprintf(stderr,
				        "fastdyn-const-pc: fallback source=0x%" PRIx64
				        " destination=0x%zx reason=%s\n",
				        insn ? insn->vaddr : 0,
				        cb->inline_insn.entry.offset, fallback_reason);
			}
			update_reg(cb->inline_insn.imm, cb->inline_insn.entry.offset);
		}
		break;
	}
	case PLUGIN_CB_INLINE_UPDATE_MEM:
		gen_inline_update_mem_cb(&cb->inline_insn);
		break;

	case PLUGIN_CB_INLINE_LOG_REG:
		gen_inline_log_reg_cb(&cb->inline_insn);
		break;
	case PLUGIN_CB_INLINE_LOAD_IO:
		gen_inline_load_io_cb(&cb->inline_insn);
		break;
	case PLUGIN_CB_INLINE_STORE_IO:
        gen_inline_store_io_cb(&cb->inline_insn);
		break;
    default:
        g_assert_not_reached();
    }
}

static void inject_cb(struct qemu_plugin_dyn_cb *cb)
{
    inject_cb_with_context(cb, NULL, NULL, -1, -1);
}

static void inject_mem_cb(struct qemu_plugin_dyn_cb *cb,
                          enum qemu_plugin_mem_rw rw,
                          qemu_plugin_meminfo_t meminfo, TCGv_i64 addr)
{
    switch (cb->type) {
    case PLUGIN_CB_MEM_REGULAR:
        if (rw & cb->regular.rw) {
            gen_mem_cb(&cb->regular, meminfo, addr);
        }
        break;
    case PLUGIN_CB_INLINE_ADD_U64:
    case PLUGIN_CB_INLINE_STORE_U64:
        if (rw & cb->inline_insn.rw) {
            inject_cb(cb);
        }
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_mem_value(const TCGOp *op)
{
    TCGTemp *low = arg_temp(op->args[1]);
    ptrdiff_t low_offset = offsetof(CPUState, neg.plugin_mem_value_low) -
                           sizeof(CPUState);

    if (TCGOP_TYPE(op) == TCG_TYPE_I32) {
        tcg_gen_st_i32(temp_tcgv_i32(low), tcg_env,
                       low_offset + HOST_BIG_ENDIAN * 4);
    } else {
        tcg_gen_st_i64(temp_tcgv_i64(low), tcg_env, low_offset);
        if (TCGOP_TYPE(op) == TCG_TYPE_I128) {
            TCGTemp *high = arg_temp(op->args[2]);
            tcg_gen_st_i64(temp_tcgv_i64(high), tcg_env,
                           offsetof(CPUState, neg.plugin_mem_value_high) -
                           sizeof(CPUState));
        }
    }
}

static void plugin_gen_inject(struct qemu_plugin_tb *plugin_tb)
{
    TCGOp *op, *next;
    int insn_idx = -1;

    if (unlikely(qemu_loglevel_mask(LOG_TB_OP_PLUGIN)
                 && qemu_log_in_addr_range(tcg_ctx->plugin_db->pc_first))) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "OP before plugin injection:\n");
            tcg_dump_ops(tcg_ctx, logfile, false);
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }

    /*
     * While injecting code, we cannot afford to reuse any ebb temps
     * that might be live within the existing opcode stream.
     * The simplest solution is to release them all and create new.
     */
    tcg_temp_ebb_reset_freed(tcg_ctx);

    QTAILQ_FOREACH_SAFE(op, &tcg_ctx->ops, link, next) {
        switch (op->opc) {
        case INDEX_op_insn_start:
            insn_idx++;
            break;

        case INDEX_op_plugin_cb:
        {
            enum plugin_gen_from from = op->args[0];
            struct qemu_plugin_insn *insn = NULL;
            const GArray *cbs;
            int i, n;

            if (insn_idx >= 0) {
                insn = g_ptr_array_index(plugin_tb->insns, insn_idx);
            }

            tcg_ctx->emit_before_op = op;

            switch (from) {
            case PLUGIN_GEN_AFTER_TB:
                if (plugin_tb->mem_helper) {
                    gen_disable_mem_helper();
                }
                break;

            case PLUGIN_GEN_AFTER_INSN:
                assert(insn != NULL);
                if (insn->mem_helper) {
                    gen_disable_mem_helper();
                }
                break;

            case PLUGIN_GEN_FROM_TB:
                assert(insn == NULL);

                cbs = plugin_tb->cbs;
                for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                    inject_cb(
                        &g_array_index(cbs, struct qemu_plugin_dyn_cb, i));
                }
                break;

            case PLUGIN_GEN_FROM_INSN:
                assert(insn != NULL);

                gen_enable_mem_helper(plugin_tb, insn);

                cbs = insn->insn_cbs;
                for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                    inject_cb_with_context(
                        &g_array_index(cbs, struct qemu_plugin_dyn_cb, i),
                        plugin_tb, insn, insn_idx, i);
                }
                break;

            default:
                g_assert_not_reached();
            }

            tcg_ctx->emit_before_op = NULL;
            tcg_op_remove(tcg_ctx, op);
            break;
        }

        case INDEX_op_plugin_mem_cb:
        {
            TCGv_i64 addr = temp_tcgv_i64(arg_temp(op->args[0]));
            qemu_plugin_meminfo_t meminfo = op->args[3];
            enum qemu_plugin_mem_rw rw =
                (qemu_plugin_mem_is_store(meminfo)
                 ? QEMU_PLUGIN_MEM_W : QEMU_PLUGIN_MEM_R);
            struct qemu_plugin_insn *insn;
            const GArray *cbs;
            int i, n;

            assert(insn_idx >= 0);
            insn = g_ptr_array_index(plugin_tb->insns, insn_idx);

            tcg_ctx->emit_before_op = op;

            cbs = insn->mem_cbs;
            bool have_value = false;
            for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                struct qemu_plugin_dyn_cb *cb =
                    &g_array_index(cbs, struct qemu_plugin_dyn_cb, i);

                /* Inline callbacks use only their scoreboard. A regular
                 * callback may read the value through the plugin API. */
                if (!have_value && cb->type == PLUGIN_CB_MEM_REGULAR &&
                    (rw & cb->regular.rw)) {
                    gen_mem_value(op);
                    have_value = true;
                }
                inject_mem_cb(cb, rw, meminfo, addr);
            }

            tcg_ctx->emit_before_op = NULL;
            tcg_op_remove(tcg_ctx, op);
            break;
        }

        default:
            /* plugins don't care about any other ops */
            break;
        }
    }
}

bool plugin_gen_tb_start(CPUState *cpu, const DisasContextBase *db)
{
    struct qemu_plugin_tb *ptb;

    if (!test_bit(QEMU_PLUGIN_EV_VCPU_TB_TRANS,
                  cpu->plugin_state->event_mask)) {
        return false;
    }

    tcg_ctx->plugin_db = db;
    tcg_ctx->plugin_insn = NULL;
    ptb = tcg_ctx->plugin_tb;

    if (ptb) {
        /* Reset callbacks */
        if (ptb->cbs) {
            g_array_set_size(ptb->cbs, 0);
        }
        ptb->n = 0;
        ptb->mem_helper = false;
    } else {
        ptb = g_new0(struct qemu_plugin_tb, 1);
        tcg_ctx->plugin_tb = ptb;
        ptb->insns = g_ptr_array_new();
    }

    tcg_gen_plugin_cb(PLUGIN_GEN_FROM_TB);
    return true;
}

void plugin_gen_insn_start(CPUState *cpu, const DisasContextBase *db)
{
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;
    struct qemu_plugin_insn *insn;
    size_t n = db->num_insns;
    vaddr pc;

    assert(n >= 1);
    ptb->n = n;
    if (n <= ptb->insns->len) {
        insn = g_ptr_array_index(ptb->insns, n - 1);
    } else {
        assert(n - 1 == ptb->insns->len);
        insn = g_new0(struct qemu_plugin_insn, 1);
        g_ptr_array_add(ptb->insns, insn);
    }

    tcg_ctx->plugin_insn = insn;
    insn->calls_helpers = false;
    insn->mem_helper = false;
    insn->fastdyn_const_pc_state = fastdyn_const_pc_insn_state(db);
    if (insn->insn_cbs) {
        g_array_set_size(insn->insn_cbs, 0);
    }
    if (insn->mem_cbs) {
        g_array_set_size(insn->mem_cbs, 0);
    }

    pc = db->pc_next;
    insn->vaddr = pc;

    tcg_gen_plugin_cb(PLUGIN_GEN_FROM_INSN);
}

void plugin_gen_insn_end(void)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;
    struct qemu_plugin_insn *pinsn = tcg_ctx->plugin_insn;

    pinsn->len = db->fake_insn ? db->record_len : db->pc_next - pinsn->vaddr;

    tcg_gen_plugin_cb(PLUGIN_GEN_AFTER_INSN);
}

/* Keep every callback in its original position. A FastDyn virtual marked
 * '*' exits the TB before the guest instruction. A returning virtual also
 * needs a translated-state proof: an opaque callback can write xPSR or
 * FP state even when it promises to leave the PC alone. */
static bool fw_bl_callbacks_preserve_key(const GArray *callbacks)
{
    for (unsigned i = 0; callbacks && i < callbacks->len; i++) {
        const struct qemu_plugin_dyn_cb *cb =
            &g_array_index(callbacks, struct qemu_plugin_dyn_cb, i);
        switch (cb->type) {
        case PLUGIN_CB_REGULAR:
            if ((cb->regular.rw & QEMU_PLUGIN_CB_RW_CFI) ||
                !(cb->regular.rw & QEMU_PLUGIN_CB_PRESERVES_TB_KEY)) {
                return false;
            }
            break;
        case PLUGIN_CB_INLINE_ADD_U64:
        case PLUGIN_CB_INLINE_STORE_U64:
        case PLUGIN_CB_INLINE_LOG_REG:
            break;
        case PLUGIN_CB_INLINE_CONST_REG:
            if (cb->inline_insn.imm >= 15) {
                return false;
            }
            break;
        case PLUGIN_CB_INLINE_UPDATE_REG: {
            const UpdateEntry *entry = cb->inline_insn.entry.data;
            if (!entry || entry->type != TARGET_REGISTER || cb->inline_insn.imm >= 15 ||
                (entry->value_type != VALUE_IMMEDIATE && entry->value_type != VALUE_REGISTER)) {
                return false;
            }
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

/*
 * There are cases where we never get to finalise a translation - for
 * example a page fault during translation. As a result we shouldn't
 * do any clean-up here and make sure things are reset in
 * plugin_gen_tb_start.
 */
void plugin_gen_tb_end(CPUState *cpu, size_t num_insns)
{
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;

    /* translator may have removed instructions, update final count */
    g_assert(num_insns <= ptb->n);
    ptb->n = num_insns;

    /* collect instrumentation requests */
    qemu_plugin_tb_trans_cb(cpu, ptb);

    if (tcg_fw_bl_pending()) {
        if (!fw_bl_callbacks_preserve_key(ptb->cbs)) {
            tcg_fw_bl_cancel();
        }
        for (size_t i = 0; tcg_fw_bl_pending() && i < ptb->n; i++) {
            struct qemu_plugin_insn *insn = g_ptr_array_index(ptb->insns, i);
            if (!fw_bl_callbacks_preserve_key(insn->insn_cbs) ||
                (insn->mem_cbs && insn->mem_cbs->len)) {
                tcg_fw_bl_cancel();
            }
        }
    }

    /* inject the instrumentation at the appropriate places */
    plugin_gen_inject(ptb);

    /* reset plugin translation state (plugin_tb is reused between blocks) */
    tcg_ctx->plugin_db = NULL;
    tcg_ctx->plugin_insn = NULL;
}

static int64_t supercache_decode_sleb128(const uint8_t **pp)
{
    const uint8_t *p = *pp;
    int64_t value = 0;
    int byte;
    int shift = 0;

    do {
        byte = *p++;
        value |= (int64_t)(byte & 0x7f) << shift;
        shift += 7;
    } while (byte & 0x80);
    if (shift < 64 && (byte & 0x40)) {
        value |= -(int64_t)1 << shift;
    }
    *pp = p;
    return value;
}

/*
 * Re-run translation callbacks for a restored native TB.  Plugins frequently
 * use these callbacks to initialize data referenced by their generated
 * instrumentation.  No TCG operations are emitted here: the instrumentation
 * itself is already present in the cached host code.
 */
unsigned qemu_plugin_supercache_rehydrate(CPUState *cpu, TranslationBlock *tb,
                                          vaddr pc, bool omit)
{
    DisasContextBase db = { 0 };
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;
    uint64_t insn_data[INSN_START_WORDS] = { 0 };
    const uint8_t *search = tcg_supercache_search_data(tb);
    void *host_pc = NULL;

    if (!search) {
        search = tb->tc.ptr + tb->tc.size;
    }

    if (!test_bit(QEMU_PLUGIN_EV_VCPU_TB_TRANS,
                  cpu->plugin_state->event_mask)) {
        return 0;
    }

    if (omit) {
        /* Preserve the original executable-page probes, which may fault. */
        get_page_addr_code_hostp(cpu_env(cpu), pc, &host_pc);
        if (tb_page_addr1(tb) != (tb_page_addr_t)-1) {
            get_page_addr_code_hostp(cpu_env(cpu), TARGET_PAGE_ALIGN(pc),
                                     &db.host_addr[1]);
        }
        tcg_ctx->gen_tb = NULL;
        tcg_ctx->plugin_db = NULL;
        tcg_ctx->plugin_insn = NULL;
        return 0;
    }

    if (!ptb) {
        ptb = g_new0(struct qemu_plugin_tb, 1);
        ptb->insns = g_ptr_array_new();
        tcg_ctx->plugin_tb = ptb;
    }
    if (ptb->cbs) {
        g_array_set_size(ptb->cbs, 0);
    }
    ptb->n = tb->icount;
    ptb->mem_helper = false;

    if (!(tb_cflags(tb) & CF_PCREL)) {
        insn_data[0] = tb->pc;
    }
    for (size_t i = 0; i < ptb->n; i++) {
        struct qemu_plugin_insn *insn;

        for (size_t j = 0; j < INSN_START_WORDS; j++) {
            insn_data[j] += supercache_decode_sleb128(&search);
        }
        /* Skip the encoded host instruction-end delta. */
        supercache_decode_sleb128(&search);

        if (i < ptb->insns->len) {
            insn = g_ptr_array_index(ptb->insns, i);
        } else {
            insn = g_new0(struct qemu_plugin_insn, 1);
            g_ptr_array_add(ptb->insns, insn);
        }
        if (insn->insn_cbs) {
            g_array_set_size(insn->insn_cbs, 0);
        }
        if (insn->mem_cbs) {
            g_array_set_size(insn->mem_cbs, 0);
        }
        insn->vaddr = insn_data[0];
        if (tb_cflags(tb) & CF_PCREL) {
            insn->vaddr += pc & TARGET_PAGE_MASK;
        }
        insn->calls_helpers = false;
        insn->mem_helper = false;
    }
    for (size_t i = 0; i < ptb->n; i++) {
        struct qemu_plugin_insn *insn = g_ptr_array_index(ptb->insns, i);
        vaddr end = i + 1 < ptb->n
            ? ((struct qemu_plugin_insn *)
               g_ptr_array_index(ptb->insns, i + 1))->vaddr
            : pc + tb->size;

        insn->len = end - insn->vaddr;
    }

    get_page_addr_code_hostp(cpu_env(cpu), pc, &host_pc);
    db.tb = tb;
    db.pc_first = pc;
    db.pc_next = pc + tb->size;
    db.num_insns = tb->icount;
    db.host_addr[0] = host_pc;
    db.code_mmuidx = cpu_mmu_index(cpu, true);
    if (tb_page_addr1(tb) != (tb_page_addr_t)-1) {
        get_page_addr_code_hostp(cpu_env(cpu), TARGET_PAGE_ALIGN(pc),
                                 &db.host_addr[1]);
    }

    tcg_ctx->plugin_db = &db;
    tcg_ctx->gen_tb = tb;
    unsigned callbacks = qemu_plugin_tb_trans_cb(cpu, ptb);
    tcg_ctx->gen_tb = NULL;
    tcg_ctx->plugin_db = NULL;
    tcg_ctx->plugin_insn = NULL;
    return callbacks;
}
