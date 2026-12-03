/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TCG_HELPER_SPECIALIZE_H
#define TCG_HELPER_SPECIALIZE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Generated registry objects use this C interface without target-specific headers. */
#define TCG_HELPER_SPECIALIZATION_NARGS 7
typedef struct TCGHelperSpecialization {
    const void *original;
    const void *target;
    const char *symbol;
    uint8_t widths[TCG_HELPER_SPECIALIZATION_NARGS];
    uint64_t values[TCG_HELPER_SPECIALIZATION_NARGS];
} TCGHelperSpecialization;

/* A site policy is optional. Rows are sorted by the five integer fields. */
typedef struct TCGHelperSpecializationSite {
    uint64_t pc;
    uint64_t cs_base;
    uint32_t flags;
    uint32_t cflags;
    uint32_t ordinal;
    const TCGHelperSpecialization *variant;
} TCGHelperSpecializationSite;

void tcg_register_helper_specializations(const TCGHelperSpecialization *entries,
                                         size_t count);
void tcg_register_helper_specialization_sites(
    const TCGHelperSpecializationSite *sites, size_t count);
/* A linked catalog may specialize reads of the ARM CPU feature word. */
void tcg_register_arm_helper_model_v1(const char *cpu_type, uint64_t features,
                                      uint64_t features_offset);
/* CPU-local TB getters are selected after model properties have been realized.
 * The optional getter catalog does not impose a CPU requirement on the VM. */
struct CPUState;
struct TCGTBCPUState;
typedef struct TCGTBCPUState (*TCGArmTBGetter)(struct CPUState *cpu);
void tcg_register_arm_tb_getters_v1(const char *cpu_type, uint64_t features,
                                    uint64_t features_offset,
                                    TCGArmTBGetter live, TCGArmTBGetter folded);
struct Error;
bool tcg_choose_arm_tb_getter(const char *cpu_type, uint64_t features,
                             uint64_t features_offset, TCGArmTBGetter *getter,
                             struct Error **errp);
bool tcg_configure_arm_tb_getter(struct CPUState *cpu, const char *cpu_type,
                                uint64_t features, uint64_t features_offset,
                                struct Error **errp);
bool tcg_check_arm_helper_model(const char *cpu_type, uint64_t features,
                                uint64_t features_offset, struct Error **errp);
bool tcg_helper_specialization_enabled(void);
struct TCGOp;
struct TranslationBlock;
const TCGHelperSpecialization *tcg_pick_helper_specialization(
    struct TCGOp *op, const struct TranslationBlock *tb, uint32_t ordinal);

#endif
