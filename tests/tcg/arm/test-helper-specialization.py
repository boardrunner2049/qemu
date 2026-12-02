#!/usr/bin/env python3
"""Check actual Cortex-M4 TCG helper selection and guest flags for a linked catalog."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    args = parser.parse_args()
    qemu = args.qemu.resolve(strict=True)
    name = "scopt_spec_helper_shl_cc_a1_i32_1"
    with tempfile.TemporaryDirectory(prefix="qemu-helper-spec-") as tmp:
        work = Path(tmp)
        asm = Path(__file__).with_name("helper-specialized-shl.S")
        obj, elf = work / "guest.o", work / "guest.elf"
        subprocess.run(["arm-none-eabi-as", "-o", obj, asm], check=True)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x08004000", "-e", "reset",
                        "-o", elf, obj], check=True)
        argv = [qemu, "-M", "cortexm,memory-backend=ram0", "-cpu", "cortex-m4",
                "-m", "32M", "-object", "memory-backend-ram,id=ram0,size=32M",
                "-global", "cortexm-soc.ram_baseaddr0=0x20000000",
                "-global", "armv7m.init-nsvtor=0x08004000", "-display", "none",
                "-icount", "shift=4,sleep=off,align=off", "-semihosting-config",
                "enable=on,target=native", "-kernel", elf, "-accel", "tcg,thread=single"]
        for setting, symbol in [("off", "helper_shl_cc"), ("on", name)]:
            env = dict(os.environ, QEMU_TCG_HELPER_SPECIALIZE=setting,
                       QEMU_TCG_HELPER_SPECIALIZE_STATS=str(work / "stats.json"))
            script = work / "count.gdb"
            script.write_text("set pagination off\nset $hits=0\n" + f"break *{symbol}\n"
                              + "commands\nsilent\nset $hits=$hits+1\ncontinue\nend\n"
                                "run\nprintf \"helper executions=%d\\n\", $hits\n")
            run = subprocess.run(["gdb", "-nx", "-batch", "-x", script, "--args", *argv],
                                 env=env, capture_output=True, text=True, timeout=30, check=True)
            log = run.stdout + run.stderr
            if "PASS shl x=1 48 calls" not in log or "helper executions=48" not in log:
                raise SystemExit(log)
            stats = json.loads((work / "stats.json").read_bytes())
            row, = (r for r in stats["variants"] if r["symbol"] == name)
            if bool(row["emitted"]) != (setting == "on"):
                raise SystemExit(f"incorrect {setting} compile diagnostic: {row}")
        print("48 live calls per mode matched the expected return, NZCV, and target")


if __name__ == "__main__":
    main()
