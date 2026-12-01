#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check SC7 loading of public Cortex-M4 BL slots in PC-relative and sealed replay.

Run with FastDyn's scopt Python package, Arm binutils and a FastDyn QEMU build.
The native cache requires the same address layout for capture and replay.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

from scopt.formats.sc_records import read_sc
from scopt.formats.supercache import directory_size, write_region_cache
from scopt.link import FirmwareMemberLink, FirmwareRegionLink


SOURCE_PC = 0x08004400
SOURCE_RAM_ADDR = 0x0a004400  # cortexm flash starts at 0x0a000000 in RAMBlock
RESET_MARKER = bytes.fromhex("0f1f8400424c4644")


def align_up(value, alignment):
    return (value + alignment - 1) & -alignment


def add_region(captured, output, exact, direct):
    """Append one private member whose source the SC7 loader must inspect."""
    public = read_sc(captured, strict=True)
    units = public.units()
    source = next(unit for unit in units
                  if unit.record.page_addr0 == SOURCE_RAM_ADDR
                  and unit.record.pc == (SOURCE_PC if exact else 0)
                  and unit.record.flags == 0x110 and unit.record.guest_size == 4
                  and unit.record.icount == 1)
    reset = source.record.jmp_reset_offset[0]
    if direct:
        assert source.code[reset:reset + len(RESET_MARKER)] == RESET_MARKER
    else:
        assert reset == 0xffff

    start = align_up(max(unit.record.end_offset for unit in units), 64)
    code = align_up(start + public.header.tb_size, 16)
    end = code + len(source.body)
    uid = str(source.slot)
    member = FirmwareMemberLink(
        source_uid=uid, inline_context=(), tb_offset=start, tc_offset=code,
        tc_size=len(source.code), search_offset=code + len(source.code),
        search_size=len(source.search), descriptor=bytes(public.header.tb_size),
        code=source.code, search=source.search, guest_vaddr=SOURCE_PC,
        source_hash=hashlib.sha256(source.body).hexdigest())
    region = FirmwareRegionLink("sha256:" + "2" * 64, "sha256:" + "3" * 64,
                                0, (member,), (uid,), start, end)
    link = SimpleNamespace(
        units=[SimpleNamespace(uid=uid, new_tb_offset=source.record.tb_offset)],
        firmware_regions=(region,), firmware_table_offset=align_up(end, 8),
        firmware_table_size=directory_size((region,)))
    write_region_cache(output, public.header, [(u.record_bytes, u.body) for u in units], link)


def flight(qemu, firmware, cache, environment):
    args = ["setarch", os.uname().machine, "-R", qemu, "-M", "cortexm,memory-backend=ram0",
            "-cpu", "cortex-m4", "-m", "32M", "-object", "memory-backend-ram,id=ram0,size=32M",
            "-global", "cortexm-soc.ram_baseaddr0=0x20000000",
            "-global", "armv7m.init-nsvtor=0x08004000", "-display", "none",
            "-icount", "shift=4,sleep=off,align=off", "-semihosting-config", "enable=on,target=native",
            "-accel", f"tcg,thread=single,tb-size=32,supercache={cache}", "-kernel", firmware]
    proc = subprocess.run(args, env=environment, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=25)
    if proc.returncode or "direct-bl-mpu-pass" not in proc.stdout:
        raise RuntimeError(f"{cache} exited with {proc.returncode}\n{proc.stdout}")


def check(qemu, firmware, work, exact, direct):
    work.mkdir()
    captured = work / "public.sc"
    image = work / "region.sc"
    env = {k: v for k, v in os.environ.items() if not k.startswith("QEMU_SC")}
    env["QEMU_TB_DIRECT_BL"] = "on" if direct else "off"
    capture_env = env.copy()
    if exact:
        capture_env.update(QEMU_SCOPT_SEALED_RANGES="8004400-8004402,8004800-8004802",
                           QEMU_SCOPT_SEALED_TRACE=str(work / "coverage"))
    flight(qemu, firmware, captured, capture_env)
    add_region(captured, image, exact, direct)

    # The copied code is only a directory member. Suppress activation, retaining
    # the normal directory validation that runs before public native pages exist.
    env.update(QEMU_SC_V7_EXPERIMENT="no-regions", QEMU_SC_V7_STATS=str(work / "regions.json"),
               QEMU_SC_RESTORE_STATS=str(work / "restore.json"))
    if exact:
        env["QEMU_SC_SEALED"] = "icount"
    flight(qemu, firmware, image, env)
    regions = json.loads((work / "regions.json").read_bytes())
    restore = json.loads((work / "restore.json").read_bytes())
    assert regions["loaded"] and regions["mode"] == "safe"
    assert regions["sealed_runtime"] == ("icount" if exact else "off")
    assert restore["records_validated"] and restore["all"]["attempted"]
    assert restore.get("direct_bl_regions_excluded", 0) == int(direct)
    assert bool(restore.get("direct_bl_links_installed", 0)) == direct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    qemu = parser.parse_args().qemu.resolve(strict=True)
    source = Path(__file__).resolve().parent / "system/test-direct-bl-mpu.S"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        obj, firmware = work / "mpu.o", work / "mpu.elf"
        subprocess.run(["arm-none-eabi-as", source, "-o", obj], check=True)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x08004000", "-e", "reset", obj, "-o", firmware],
                       check=True)
        for exact in (False, True):
            for direct in (False, True):
                case = ("exact" if exact else "pcrel") + ("-on" if direct else "-off")
                check(qemu, firmware, work / case, exact, direct)
                print(f"{case} passed")


if __name__ == "__main__":
    main()
