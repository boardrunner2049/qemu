#!/usr/bin/env python3
"""Exercise the scopt lookup ABI at real x86-64 TCG call sites on Cortex-M4."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        obj = work / "guest.o"
        elf = work / "guest.elf"
        subprocess.run(["arm-none-eabi-as", here / "system/test-scopt-lookup-state.S",
                        "-o", obj], check=True)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x08004000", "-e", "reset",
                        obj, "-o", elf], check=True)
        nm = subprocess.check_output(["arm-none-eabi-nm", elf], text=True)
        symbols = {name: int(addr, 16) for addr, _, name in
                   (line.split() for line in nm.splitlines() if len(line.split()) == 3)}
        cmd = [args.qemu.resolve(), "-M", "cortexm,memory-backend=ram0", "-cpu",
               "cortex-m4", "-m", "32M", "-object", "memory-backend-ram,id=ram0,size=32M",
               "-global", "cortexm-soc.ram_baseaddr0=0x20000000", "-global",
               "armv7m.init-nsvtor=0x08004000", "-display", "none", "-icount",
               "shift=4,sleep=off,align=off", "-semihosting-config", "enable=on,target=native",
               "-kernel", elf, "-accel", "tcg,thread=single"]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("QEMU_SC", "QEMU_TB"))}
        result = subprocess.check_output(cmd, stderr=subprocess.STDOUT, env=env, timeout=15)
        assert b"scopt-lookup-state-pass" in result, result

        # Use the debugger to retarget each call on the original helper ABI.
        # The M4 fixture leaves FP disabled (FPEXC_EL=1). Interworking
        # changes only Thumb, and the fault handler also sets HANDLER.
        # CPUARMState begins with the sixteen uint32_t AArch32 registers.
        sites = {
            "first": "arm_f00000110_b0000000000800408",
            "second": "arm_live_thumb_f00000110_b0000000000000408",
            "bad_target": "arm_live_thumb_f00000110_b0000000000000408",
            "handler_call": "arm_f00000110_b0000000000800409",
        }
        gdb = ["set pagination off", "set $hits = 0", "break *helper_lookup_tb_ptr",
               "commands", "silent", "set $guest_pc = ((unsigned int *)$rdi)[15]"]
        for name, suffix in sites.items():
            gdb += [f"if $guest_pc == {symbols[name]}", "set $hits = $hits + 1",
                    f"set $pc = &scopt_lookup_tb_ptr_{suffix}", "end"]
        gdb += ["continue", "end", "run", "if $hits != 4", "quit 1", "end"]
        script = work / "switch.gdb"
        script.write_text("\n".join(gdb) + "\n")
        result = subprocess.check_output(["gdb", "-nx", "-q", "-batch", "-x",
                                          script, "--args", *cmd],
                                         stderr=subprocess.STDOUT, env=env, timeout=20)
        assert b"scopt-lookup-state-pass" in result, result
        print("Checked four real lookup transfers, including Thumb clear and UsageFault handler")


if __name__ == "__main__":
    main()
