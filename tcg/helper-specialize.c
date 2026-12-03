/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Select a linked native helper variant during TCG register allocation. */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/translation-block.h"
#include "tcg/tcg.h"
#include "tcg/helper-info.h"
#include "tcg/helper-specialize.h"
#include "tcg-internal.h"

static const TCGHelperSpecialization *catalog;
static size_t count;
static bool site_policy;
static const TCGHelperSpecializationSite *selected_sites;
static size_t site_count;
static gsize configured;
static bool enabled;
static const char *stats_path;
static GHashTable *by_original;
static uint64_t *emissions;
static GMutex stats_lock;
static const char *arm_model_type;
static uint64_t arm_model_features;
static uint64_t arm_model_features_offset;

static struct {
    const char *cpu_type;
    uint64_t features;
    uint64_t features_offset;
    TCGArmTBGetter live;
    TCGArmTBGetter folded;
} arm_getters;

void tcg_register_arm_tb_getters_v1(const char *cpu_type, uint64_t features,
                                    uint64_t features_offset,
                                    TCGArmTBGetter live, TCGArmTBGetter folded)
{
    g_assert(!configured && !arm_getters.cpu_type && cpu_type && *cpu_type);
    g_assert(live && folded);
    arm_getters.cpu_type = cpu_type;
    arm_getters.features = features;
    arm_getters.features_offset = features_offset;
    arm_getters.live = live;
    arm_getters.folded = folded;
}

bool tcg_choose_arm_tb_getter(const char *cpu_type, uint64_t features,
                             uint64_t features_offset, TCGArmTBGetter *getter,
                             Error **errp)
{
    const char *mode = g_getenv("QEMU_TCG_ARM_TB_STATE");

    if (!mode || !strcmp(mode, "original")) {
        return true;
    }
    if (strcmp(mode, "llvm-o3") && strcmp(mode, "model")) {
        error_setg(errp, "QEMU_TCG_ARM_TB_STATE must be original, llvm-o3 or model");
        return false;
    }
    if (arm_getters.cpu_type && !strcmp(cpu_type, arm_getters.cpu_type) &&
        features == arm_getters.features &&
        features_offset == arm_getters.features_offset &&
        tcg_helper_specialization_enabled()) {
        *getter = !strcmp(mode, "model") ? arm_getters.folded : arm_getters.live;
    }
    return true;
}

void tcg_register_arm_helper_model_v1(const char *cpu_type, uint64_t features,
                                      uint64_t features_offset)
{
    g_assert(!configured && !arm_model_type && cpu_type && *cpu_type);
    arm_model_type = cpu_type;
    arm_model_features = features;
    arm_model_features_offset = features_offset;
}

bool tcg_check_arm_helper_model(const char *cpu_type, uint64_t features,
                                uint64_t features_offset, Error **errp)
{
    ERRP_GUARD();

    if (!arm_model_type || !tcg_helper_specialization_enabled()) {
        return true;
    }
    if (!strcmp(cpu_type, arm_model_type) && features == arm_model_features &&
        features_offset == arm_model_features_offset) {
        return true;
    }
    error_setg(errp, "TCG helper catalog requires %s features=0x%" PRIx64
               " offset=0x%" PRIx64 ", realized %s features=0x%" PRIx64
               " offset=0x%" PRIx64, arm_model_type, arm_model_features,
               arm_model_features_offset, cpu_type, features, features_offset);
    error_append_hint(errp, "Use a matching catalog or set "
                      "QEMU_TCG_HELPER_SPECIALIZE=off.\n");
    return false;
}

void tcg_register_helper_specializations(const TCGHelperSpecialization *entries,
                                         size_t n)
{
    g_assert(!catalog && !configured && entries && n);
    catalog = entries;
    count = n;
}

void tcg_register_helper_specialization_sites(
    const TCGHelperSpecializationSite *sites, size_t n)
{
    g_assert(catalog && !configured && !site_policy && (sites || !n));
    site_policy = true;
    selected_sites = sites;
    site_count = n;
}

static int compare_site(const void *left, const void *right)
{
    const TCGHelperSpecializationSite *a = left, *b = right;

    if (a->pc != b->pc) {
        return a->pc < b->pc ? -1 : 1;
    }
    if (a->cs_base != b->cs_base) {
        return a->cs_base < b->cs_base ? -1 : 1;
    }
    if (a->flags != b->flags) {
        return a->flags < b->flags ? -1 : 1;
    }
    if (a->cflags != b->cflags) {
        return a->cflags < b->cflags ? -1 : 1;
    }
    return (a->ordinal > b->ordinal) - (a->ordinal < b->ordinal);
}

static void write_stats(void)
{
    g_autoptr(GString) json = g_string_new("");
    uint64_t total = 0;

    g_string_append_printf(json, "{\"schema\":\"qemu.tcg-helper-specialization/1\","
                           "\"enabled\":%s,\"catalog_variants\":%zu,\"variants\":[",
                           enabled ? "true" : "false", count);
    g_mutex_lock(&stats_lock);
    for (size_t i = 0; i < count; i++) {
        uint64_t n = emissions[i];
        g_string_append_printf(json, "%s{\"symbol\":\"%s\",\"emitted\":%" PRIu64 "}",
                               i ? "," : "", catalog[i].symbol, n);
        total += n;
    }
    g_mutex_unlock(&stats_lock);
    g_string_append_printf(json, "],\"emitted_call_sites\":%" PRIu64 "}\n", total);
    g_autoptr(GError) err = NULL;
    if (!g_file_set_contents(stats_path, json->str, json->len, &err)) {
        error_report("cannot write helper specialization stats: %s", err->message);
    }
}

bool tcg_helper_specialization_enabled(void)
{
    if (g_once_init_enter(&configured)) {
        const char *mode = getenv("QEMU_TCG_HELPER_SPECIALIZE");
        if (mode && strcmp(mode, "on") && strcmp(mode, "off")) {
            error_report("QEMU_TCG_HELPER_SPECIALIZE must be on or off");
            exit(EXIT_FAILURE);
        }
        enabled = mode && !strcmp(mode, "on");
        if (enabled && !count) {
            error_report("this QEMU contains no TCG helper specialization catalog");
            exit(EXIT_FAILURE);
        }
        if (enabled && !site_policy) {
            by_original = g_hash_table_new(g_direct_hash, g_direct_equal);
            /* The generator puts the most specific sets of constants first. */
            for (size_t i = 0; i < count; i++) {
                GPtrArray *variants = g_hash_table_lookup(by_original, catalog[i].original);
                if (!variants) {
                    variants = g_ptr_array_new();
                    g_hash_table_insert(by_original, (void *)catalog[i].original, variants);
                }
                g_ptr_array_add(variants, (void *)&catalog[i]);
            }
        }
        stats_path = getenv("QEMU_TCG_HELPER_SPECIALIZE_STATS");
        if (stats_path) {
            emissions = g_new0(uint64_t, count);
            atexit(write_stats);
        }
        g_once_init_leave(&configured, 1);
    }
    return enabled;
}

const TCGHelperSpecialization *tcg_pick_helper_specialization(
    TCGOp *op, const TranslationBlock *tb, uint32_t ordinal)
{
    const TCGHelperInfo *info = tcg_call_info(op);
    const void *target = tcg_call_func(op);
    if (!tcg_helper_specialization_enabled() || target != info->func) {
        return NULL;
    }
    const TCGHelperSpecializationSite *site = NULL;
    GPtrArray *variants = NULL;
    if (site_policy) {
        uint32_t cflags = tb_cflags(tb);
        if (!site_count || (cflags & CF_PCREL)) {
            /* A PC-relative TB may execute at several guest addresses. */
            return NULL;
        }
        TCGHelperSpecializationSite key = {
            .pc = tb->pc, .cs_base = tb->cs_base, .flags = tb->flags,
            .cflags = cflags, .ordinal = ordinal,
        };
        site = bsearch(&key, selected_sites, site_count, sizeof(key), compare_site);
        if (!site || site->variant->original != target) {
            return NULL;
        }
    } else {
        variants = g_hash_table_lookup(by_original, target);
        if (!variants) {
            return NULL;
        }
    }
    uint8_t widths[TCG_HELPER_SPECIALIZATION_NARGS] = { 0 };
    uint64_t values[TCG_HELPER_SPECIALIZATION_NARGS] = { 0 };
    for (unsigned i = 0; i < TCGOP_CALLI(op); i++) {
        const TCGCallArgumentLoc *loc = &info->in[i];
        unsigned idx = loc->arg_idx;
        TCGTemp *t = arg_temp(op->args[TCGOP_CALLO(op) + i]);
        if (idx >= TCG_HELPER_SPECIALIZATION_NARGS || loc->tmp_subindex ||
            (loc->kind != TCG_CALL_ARG_NORMAL && loc->kind != TCG_CALL_ARG_EXTEND_U &&
             loc->kind != TCG_CALL_ARG_EXTEND_S) ||
            (t->kind != TEMP_CONST && t->val_type != TEMP_VAL_CONST)) {
            continue;
        }
        unsigned type = (info->typemask >> ((idx + 1) * 3)) & 7;
        if ((type == 2 || type == 3) &&
            (t->type == TCG_TYPE_I32 || t->type == TCG_TYPE_I64)) {
            widths[idx] = 32;
            values[idx] = (uint32_t)t->val;
        } else if ((type == 4 || type == 5) && t->type == TCG_TYPE_I64) {
            widths[idx] = 64;
            values[idx] = t->val;
        }
    }
    size_t candidates = site ? 1 : variants->len;
    for (size_t i = 0; i < candidates; i++) {
        const TCGHelperSpecialization *v = site ? site->variant :
                                                 g_ptr_array_index(variants, i);
        size_t a;
        for (a = 0; a < TCG_HELPER_SPECIALIZATION_NARGS; a++) {
            if (v->widths[a] &&
                (v->widths[a] != widths[a] || v->values[a] != values[a])) {
                break;
            }
        }
        if (a == TCG_HELPER_SPECIALIZATION_NARGS) {
            if (emissions) {
                g_mutex_lock(&stats_lock);
                emissions[v - catalog]++;
                g_mutex_unlock(&stats_lock);
            }
            return v;
        }
    }
    return NULL;
}
