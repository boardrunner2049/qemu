#!/usr/bin/env python3
"""Run the Cortex-M4 direct BL regression with the supplied FastDyn QEMU."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("qemu", type=Path)
args = parser.parse_args()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    firmware = root / "mpu.elf"
    plugin = root / "callback.so"
    subprocess.run(["arm-none-eabi-as", here / "system/test-direct-bl-mpu.S", "-o", root / "mpu.o"], check=True)
    subprocess.run(["arm-none-eabi-ld", "-Ttext=0x08004000", "-e", "reset", root / "mpu.o", "-o", firmware], check=True)
    cflags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "glib-2.0"], text=True).split()
    subprocess.run(["cc", "-fPIC", "-shared", "-I", here.parents[2] / "include/qemu", "-I", here.parents[2] / "include", here / "direct-bl-callback.c",
                    "-o", plugin, *cflags], check=True)
    for option in ["off", "on"]:
        for mode, expected_calls, eligible in [("plain", 0, True), ("source-observer", 5, True),
                                               ("source-mmio", 5, False), ("source-writer", 5, False), ("source-redirect", 5, False),
                                               ("target-redirect", 4, True), ("target-modifier", 0, True)]:
            trace = root / "trace"
            cmd = [args.qemu.resolve(), "-M", "cortexm,memory-backend=ram0", "-cpu", "cortex-m4",
                   "-m", "512M", "-object", "memory-backend-ram,id=ram0,size=512M",
                   "-global", "cortexm-soc.ram_baseaddr0=0x20000000", "-global", "armv7m.init-nsvtor=0x08004000",
                   "-icount", "shift=4,sleep=off,align=off", "-semihosting-config", "enable=on,target=native",
                   "-display", "none", "-d", "in_asm,out_asm,exec", "-D", trace, "-kernel", firmware]
            if mode != "plain":
                cmd += ["-plugin", f"{plugin},mode={mode}"]
            result = subprocess.run(cmd, env=os.environ | {"QEMU_TB_DIRECT_BL": option},
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15, check=True)
            if "direct-bl-mpu-pass" not in result.stdout:
                raise ValueError(f"{option}/{mode}: {result.stdout}")
            if mode != "plain" and f"direct-bl-callback-count={expected_calls}\n" not in result.stdout:
                raise ValueError(f"{option}/{mode}: incorrect callback delivery: {result.stdout}")
            log = trace.read_text()
            block = next(b for b in log.split("----------------") if re.search(r"IN: source\s+0x08004400:", b))
            raw = "".join(re.findall(r"^OBJD-H: ([0-9a-f]+)", block, re.M))
            marked = "0f1f8400424c4644" in raw
            if marked != (option == "on" and eligible):
                raise ValueError(f"{option}/{mode}: unexpected public jump eligibility")
            if marked:
                host = lambda pc: re.search(r"Trace 0: (0x[0-9a-f]+) \[[^/]+/0*" + pc + "/", log).group(1)
                if f"Linking TBs {host('8004400')} index 0 -> {host('8004800')}" not in log:
                    raise ValueError(f"{option}/{mode}: the marked source was never chained to the original callee")
            print(f"{option}/{mode}: passed")
