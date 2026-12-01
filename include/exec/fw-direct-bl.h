#ifndef EXEC_FW_DIRECT_BL_H
#define EXEC_FW_DIRECT_BL_H
#include "qemu/typedefs.h"
#define FW_BL_RESET_NOP "\x0f\x1f\x84\x00\x42\x4c\x46\x44"
#define FW_BL_NOP_LEN 8
#if defined(CONFIG_TCG) && !defined(CONFIG_USER_ONLY)
struct TCGOp;
bool tcg_fw_bl_pending(void);
void tcg_fw_bl_cancel(void);
void tcg_fw_bl_mark(struct TCGOp *go, uint64_t target, int insn);
bool tcg_fw_bl_enabled(void);
bool tcg_fw_bl_translation(CPUState *cpu, uint64_t from, uint64_t to);
void tcg_fw_bl_mapping_changed(CPUState *cpu);
void tcg_fw_bl_discard(void);
uint64_t tcg_fw_bl_install_count(void);
void tcg_fw_bl_debug_changed(CPUState *cpu);
#else
static inline bool tcg_fw_bl_pending(void) { return false; }
static inline void tcg_fw_bl_cancel(void) {}
static inline bool tcg_fw_bl_enabled(void) { return false; }
static inline bool tcg_fw_bl_translation(CPUState *cpu, uint64_t from, uint64_t to) { return false; }
static inline void tcg_fw_bl_mapping_changed(CPUState *cpu) {}
static inline void tcg_fw_bl_discard(void) {}
static inline uint64_t tcg_fw_bl_install_count(void) { return 0; }
static inline void tcg_fw_bl_debug_changed(CPUState *cpu) {}
#endif
#endif
