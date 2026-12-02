#!/usr/bin/env python3
"""Check the actual targets of two identical bindings at different call ordinals.

For the selected mode, use helper-specialized-sites.json as the selected_sites
array in the linked catalog. For the global mode, omit selected_sites.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    parser.add_argument("policy", choices=("selected", "global"))
    args = parser.parse_args()
    qemu = args.qemu.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="qemu-helper-sites-") as temp:
        work = Path(temp)
        commands = work / "sites.gdb"
        commands.write_text(
            "set pagination off\n"
            "break *helper_shl_cc\ncommands\nsilent\nprintf \"TARGET generic\\n\"\ncontinue\nend\n"
            "break *scopt_spec_helper_shl_cc_a1_i32_1\ncommands\nsilent\n"
            "printf \"TARGET specialized\\n\"\ncontinue\nend\nrun\n")

        # With SECOND=1, both calls have an independently provable constant.
        # With SECOND=3, the designated variant no longer fits that site.
        cases = [("off", 1, ["generic", "generic"]),
                 ("on", 1, ["generic" if args.policy == "selected" else "specialized",
                            "specialized"])]
        if args.policy == "selected":
            cases.append(("on", 3, ["generic", "generic"]))
        for mode, second, expected in cases:
            case = work / f"{mode}-{second}"
            case.mkdir()
            guest = case / "guest.elf"
            asm = Path(__file__).with_name("helper-specialized-sites.S")
            subprocess.run(["arm-none-eabi-as", "--defsym", f"SECOND={second}",
                            "-o", case / "guest.o", asm], check=True)
            subprocess.run(["arm-none-eabi-ld", "-Ttext=0x08004000", "-e", "reset",
                            "-o", guest, case / "guest.o"], check=True)
            env = dict(os.environ, QEMU_TCG_HELPER_SPECIALIZE=mode,
                       QEMU_TCG_HELPER_SPECIALIZE_STATS=str(case / "emissions.json"),
                       QEMU_SC_RESTORE_STATS=str(case / "restore.json"),
                       QEMU_SCOPT_SEALED_RANGES="8004008-800400a",
                       QEMU_SCOPT_SEALED_TRACE=str(case / "coverage.trace"))
            argv = ["gdb", "-nx", "-batch", "-x", commands, "--args", qemu,
                    "-M", "cortexm,memory-backend=ram0", "-cpu", "cortex-m4",
                    "-m", "32M", "-object", "memory-backend-ram,id=ram0,size=32M",
                    "-global", "cortexm-soc.ram_baseaddr0=0x20000000",
                    "-global", "armv7m.init-nsvtor=0x08004000", "-display", "none",
                    "-icount", "shift=4,sleep=off,align=off", "-semihosting-config",
                    "enable=on,target=native", "-kernel", guest, "-accel",
                    f"tcg,thread=single,tb-size=16,supercache={case / 'cache.sc'}"]
            for phase in ("cold", "warm"):
                result = subprocess.run(argv, env=env, capture_output=True,
                                        text=True, timeout=30, check=True)
                log = result.stdout + result.stderr
                if (re.findall(r"^TARGET (\w+)$", log, re.M) != expected
                        or "PASS exact helper sites" not in log):
                    raise SystemExit(log)
                if phase == "warm":
                    if not json.loads((case / "restore.json").read_bytes())["records_validated"]:
                        raise SystemExit("expected a warm SuperCache restore")
                    if json.loads((case / "emissions.json").read_bytes())["emitted_call_sites"]:
                        raise SystemExit("warm run emitted new specialized calls")
                print(f"{phase} {mode}, SECOND={second}: {' then '.join(expected)}")


if __name__ == "__main__":
    main()
