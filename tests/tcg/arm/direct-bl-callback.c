/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <glib.h>
#include <stdio.h>
#include <string.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

enum {
    SOURCE = 0x08004400,
    TARGET = 0x08004800,
    REPLACEMENT = 0x08004c00,
};

static const char *mode;
static unsigned calls;

static void callback(unsigned cpu, void *opaque)
{
    calls++;
    if (!strcmp(mode, "source-mmio")) {
        /* Register-read permission does not prevent a write to CPACR. */
        uint32_t cpacr = GUINT32_TO_LE(0xf << 20);
        uint32_t actual = 0;
        g_assert_cmpint(qemu_plugin_write_memory(0xe000ed88, (uint8_t *)&cpacr, sizeof(cpacr)), ==, 0);
        g_assert_cmpint(qemu_plugin_read_memory(0xe000ed88, (uint8_t *)&actual, sizeof(actual)), ==, 0);
        g_assert_cmphex(GUINT32_FROM_LE(actual) & 0xf00000, ==, 0xf00000);
    }
    if (!strcmp(mode, "source-redirect")) {
        uint32_t lr = SOURCE + 5, pc = TARGET;
        qemu_plugin_set_register((uint8_t *)&lr, 14);
        qemu_plugin_set_register((uint8_t *)&pc, 15);
    } else if (!strcmp(mode, "target-redirect")) {
        uint32_t pc = REPLACEMENT;
        qemu_plugin_set_register((uint8_t *)&pc, 15);
    }
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    bool destination = g_str_has_prefix(mode, "target-");
    uint64_t pc = destination ? TARGET : SOURCE;
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        if (qemu_plugin_insn_vaddr(insn) != pc) {
            continue;
        }
        if (!strcmp(mode, "target-modifier")) {
            qemu_plugin_u64 entry = { .offset = REPLACEMENT };
            qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(
                insn, QEMU_PLUGIN_INLINE_CONST_REG, entry, 15);
        } else {
            enum qemu_plugin_cb_flags flags = QEMU_PLUGIN_CB_R_REGS;
            if (!strcmp(mode, "source-observer")) {
                flags |= QEMU_PLUGIN_CB_PRESERVES_TB_KEY;
            } else if (g_str_has_suffix(mode, "redirect")) {
                flags = QEMU_PLUGIN_CB_RW_REGS | QEMU_PLUGIN_CB_RW_CFI;
            } else if (!strcmp(mode, "source-writer")) {
                flags = QEMU_PLUGIN_CB_RW_REGS;
            }
            qemu_plugin_register_vcpu_insn_exec_cb(insn, callback, flags, NULL);
        }
    }
}

static void finish(qemu_plugin_id_t id, void *opaque)
{
    fprintf(stderr, "direct-bl-callback-count=%u\n", calls);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    if (argc != 1 || !g_str_has_prefix(argv[0], "mode=")) {
        return -1;
    }
    mode = g_strdup(argv[0] + strlen("mode="));
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
