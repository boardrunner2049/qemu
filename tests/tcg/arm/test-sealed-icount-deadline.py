#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise sealed deadline/normal lookups and CPU state recovery on a real vCPU.

Requires Linux x86-64, GDB, a QEMU binary retaining local symbol names, Arm
binutils, a C compiler and FastDyn's scopt package. GDB enters the real QEMU
lookup from the reset vCPU thread. The type-only object describes the SysV
host calling convention without adding instructions or hooks to the emulator.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

from scopt.formats.sc_records import read_sc
from scopt.formats.supercache import (
    directory_size, write_public_cache, write_region_cache,
)
from scopt.link import FirmwareMemberLink, FirmwareRegionLink


RESET = 0x08004008
ASM = """\
.syntax unified
.cpu cortex-m4
.thumb
.section .text
.word 0x20010000
.word reset
.global reset
.thumb_func
reset:
    movs r3, #1
    adds r3, #3
    adds r3, #5
    adds r3, #7
    movs r0, #0x18
    ldr r1, =0x20026
    bkpt 0xab
    b .
.section .distant, "ax"
    it eq
    moveq r1, #1
"""
C_TYPE = """\
#include <stdint.h>
struct guest_key {
    uint64_t pc;
    uint32_t flags;
    uint32_t cflags;
    uint64_t cs_base;
} gdb_key;
"""


def build_fixture(work):
    (work / "guest.S").write_text(ASM)
    (work / "type.c").write_text(C_TYPE)
    for command in (["arm-none-eabi-as", "guest.S", "-o", "guest.o"],
                    ["arm-none-eabi-ld", "-Ttext=0x08004000",
                     "--section-start=.distant=0x0c004008", "-e", "reset",
                     "guest.o", "-o", "guest.elf"],
                    ["cc", "-g", "-c", "type.c", "-o", "type.o"]):
        subprocess.run(command, cwd=work, check=True)


def add_singleton_regions(public, sources, output):
    """Put two safe regions in directory order opposite to their native addresses."""
    align = lambda value, boundary: (value + boundary - 1) & -boundary
    end = max(r.end_offset for r in public.records)
    regions, units, addresses = [], [], []
    for source in sources:
        start = align(end, 64)
        code = align(start + public.header.tb_size, 16)
        end = code + len(source.body)
        uid = str(source.slot)
        member = FirmwareMemberLink(source_uid=uid, inline_context=(), tb_offset=start, tc_offset=code,
                                    tc_size=len(source.code), search_offset=code + len(source.code),
                                    search_size=len(source.search), descriptor=bytes(public.header.tb_size),
                                    code=source.code, search=source.search, guest_vaddr=source.record.pc,
                                    source_hash=hashlib.sha256(source.body).hexdigest())
        region_id = "sha256:" + hashlib.sha256(uid.encode()).hexdigest()
        regions.append(FirmwareRegionLink(region_id, "sha256:" + "3" * 64, 0, (member,), (uid,), start, end))
        units.append(SimpleNamespace(uid=uid, new_tb_offset=source.record.tb_offset))
        addresses.append((start, code + len(source.code) // 2))
    link = SimpleNamespace(units=units, firmware_regions=tuple(reversed(regions)),
                           firmware_table_offset=align(end, 8), firmware_table_size=directory_size(regions))
    write_region_cache(output, public.header, [(u.record_bytes, u.body) for u in public.units()], link)
    return addresses


def lookup_commands(descriptor, host, limit):
    return [
        f"set $key.cflags=$base | {limit}",
        "set $tb=((void*(*)(void*,struct guest_key))tb_htable_lookup)($cpu,$key)",
        f"set $owner=((void*(*)(unsigned long))tcg_tb_lookup)({host})",
        f"set $unwind=((unsigned char(*)(void*,unsigned long,void*))cpu_unwind_state_data)($cpu,{host},$data)",
        f"set $restore=((unsigned char(*)(void*,unsigned long))cpu_restore_state)($cpu,{host})",
        f'printf "CHECK %d %d %d %d %ld\\n", $tb==(void*){descriptor}, $tb==$owner, $unwind, $restore, *$data',
    ]


def flush_commands():
    return ["call ((void(*)(void*))cpu_exec_end)($cpu)",
            "call ((void(*)())start_exclusive)()",
            "call ((void(*)(void*))tb_flush)($cpu)",
            "call ((void(*)())end_exclusive)()",
            "call ((void(*)(void*))cpu_exec_start)($cpu)"]


def check_lookup(work, command, env, pc, normal, singleton, normal_first):
    """A descriptor must own its native midpoint and recover its own guest PC."""
    order = (0, 2, 2, 0, 1) if normal_first else (2, 0, 2, 0, 1)
    commands = [
        "set pagination off", "set confirm off", "add-symbol-file type.o 0",
        # x86-64 SysV passes this 24-byte aggregate by value on the stack.
        f"break *tb_htable_lookup if *(unsigned long long*)($rsp+8)=={RESET}",
        "run", "disable 1", "set $cpu=(void*)$rdi",
        "set $key=*(struct guest_key*)($rsp+8)", f"set $key.pc={pc}",
        "set $base=$key.cflags", "set $data=(unsigned long*)((void*(*)(unsigned long))malloc)(128)",
    ]
    for cycle in range(2):
        if cycle:
            # Match QEMU's exclusive context for a real whole-TB-cache flush.
            commands.extend(flush_commands())
        for limit in order:
            desc, host = singleton if limit else normal
            commands.extend(lookup_commands(desc, host, limit))
    limits = list(order) * 2
    if pc == RESET:
        # A single-TB invalidation retires the previously registered hot
        # translation. The canonical singleton must still be recoverable and
        # subsequently promotable to the now-vacant ordinary guest key.
        commands.append(f"call ((void(*)(void*,long))tb_phys_invalidate)((void*){normal[0]},-1)")
        for limit in (2, 0):
            commands.extend(lookup_commands(*singleton, limit))
            limits.append(limit)
    script = work / "lookup.gdb"
    script.write_text("\n".join(commands + ["quit"]) + "\n")
    r = subprocess.run(["setarch", "x86_64", "-R", "gdb", "-q", "-nx", "-batch", "-x", script, "--args", *command],
                       env=env, cwd=work, check=True, capture_output=True, text=True, timeout=30)
    rows = [list(map(int, line.split()[1:])) for line in r.stdout.splitlines() if line.startswith("CHECK ")]
    if (len(rows) != len(limits) or
            any(row[:4] != [1, 1, 1, 1] or not pc <= row[4] < (pc + (2 if cap else 14))
                for row, cap in zip(rows, limits))):
        raise AssertionError(f"failed at PC {pc:#x}, normal_first={normal_first}\n{r.stdout}\n{r.stderr}")


def check_contexts(work, command, env, units, base):
    """Alternate between two real IT states at the same immutable ROM PC."""
    pc = 0x0c00400a
    variants = {u.record.cs_base: u for u in units if u.record.pc == pc}
    assert len(variants) == 2
    commands = [
        "set pagination off", "set confirm off", "add-symbol-file type.o 0",
        f"break *tb_htable_lookup if *(unsigned long long*)($rsp+8)=={RESET}",
        "run", "disable 1", "set $cpu=(void*)$rdi",
        "set $key=*(struct guest_key*)($rsp+8)", f"set $key.pc={pc}",
    ]
    lookup = "((void*(*)(void*,struct guest_key))tb_htable_lookup)($cpu,$key)"
    states = list(variants)

    def check(state):
        descriptor = base + variants[state].record.tb_offset
        commands.extend([f"set $key.cs_base={state}", f"set $tb={lookup}",
                         f'printf "CONTEXT %d\\n", $tb==(void*){descriptor}'])

    for state in states * 2:
        check(state)
    commands.append("call ((void(*)(void*,long))tb_phys_invalidate)($tb,-1)")
    check(states[0])
    commands.extend(flush_commands())
    for state in states * 2:
        check(state)
    # An unseen flag may take the same compressed branch as a captured key.
    # The final full-key guard must still reject it.
    commands += ["set $key.flags ^= 0x40000000", f"set $tb={lookup}"]
    script = work / "contexts.gdb"
    script.write_text("\n".join(commands) + "\n")
    gdb = ["setarch", "x86_64", "-R", "gdb", "-q", "-nx", "-batch", "-x",
           script, "--args", *command]
    result = subprocess.run(gdb, cwd=work, env=env, capture_output=True,
                            text=True, timeout=30)
    miss = f"sealed supercache miss at pc=0x{pc:x}"
    if (result.stdout.splitlines().count("CONTEXT 1") != 9 or
            miss not in result.stdout + result.stderr):
        raise AssertionError(result.stdout + result.stderr)


def check_flat_host_order(work, command, env):
    """Check restored and appended TB owners after native code placement."""
    cache = work / "flat.sc"
    command = command.copy()
    command[-1] = ("tcg,thread=single,tb-size=32,one-insn-per-tb=on,"
                   f"supercache={cache}")
    run = ["setarch", "x86_64", "-R", *command]
    subprocess.run(run, cwd=work, env=env, check=True, timeout=30)
    raw = read_sc(cache, strict=True)
    units = raw.units()
    assert len(units) >= 4
    # File slots preserve guest-key precedence. SCOPT can place their native
    # bodies independently. Leave the last TB for QEMU to append on replay.
    parts = [(u.record_bytes, u.body) for u in reversed(units[:-1])]
    run[-1] += ",supercache-flat=on"
    write_public_cache(cache, raw.header, parts)
    subprocess.run(run, cwd=work, env=env, check=True, timeout=30)
    replay = read_sc(cache, strict=True)
    assert replay.count == raw.count and replay.records[-1].tb_offset > max(
        r.tb_offset for r in replay.records[:-1])
    write_public_cache(cache, raw.header, parts)
    commands = [
        "set pagination off", "set confirm off", "break *gdb_exit", "run",
        "set $lookup=(void*(*)(unsigned long))tcg_supercache_host_lookup",
        "set $invalidate=(unsigned char(*)(void*))"
        "tcg_supercache_flat_invalidate",
    ]
    base = replay.header.code_address
    for r in replay.records:
        desc, start = base + r.tb_offset, base + r.tc_offset
        end = start + r.tc_size
        for address in (start, end - 1):
            commands.append(
                f'printf "OWNER %d\\n", $lookup({address}) == (void*){desc}')
        for address in (desc, end):
            commands.append(f'printf "GAP %d\\n", $lookup({address}) == 0')
    first = replay.records[0]
    commands += [
        f"set $tb=(void*){base + first.tb_offset}",
        'printf "INVALIDATED %d\\n", $invalidate($tb)',
        f'printf "RETIRED %d\\n", $lookup({base + first.tc_offset}) == 0',
        "continue",
    ]
    script = work / "flat.gdb"
    script.write_text("\n".join(commands) + "\n")
    gdb = ["gdb", "-q", "-nx", "-batch", "-x", script, "--args"]
    result = subprocess.run(run[:3] + gdb + run[3:], cwd=work, env=env,
                            check=True, capture_output=True, text=True,
                            timeout=30)
    lines = result.stdout.splitlines()
    if (lines.count("OWNER 1") != 2 * replay.count
            or lines.count("GAP 1") != 2 * replay.count
            or "INVALIDATED 1" not in lines or "RETIRED 1" not in lines):
        raise AssertionError(result.stdout + result.stderr)


def test(qemu, work):
    build_fixture(work)
    cache = work / "cache.sc"
    accel = "tcg,thread=single,tb-size=32,supercache="
    command = [str(qemu), "-M", "cortexm,memory-backend=ram0", "-m", "32M", "-object",
               "memory-backend-ram,id=ram0,size=32M", "-cpu", "cortex-m4", "-global",
               "cortexm-soc.ram_baseaddr0=0x20000000", "-global", "armv7m.init-nsvtor=0x08004000",
               "-display", "none", "-icount", "shift=4,sleep=off,align=off", "-semihosting-config",
               "enable=on,target=native", "-kernel", str(work / "guest.elf"), "-accel", accel + str(cache)]
    # Keep the deadline and hot TBs at RESET in a sparse, >32 MiB ROM span.
    ranges = "8004008-8004018,c004008-c00400c"
    env = {k: v for k, v in os.environ.items() if not k.startswith("QEMU_SC")}
    check_flat_host_order(work, command, env)
    subprocess.run(["setarch", "x86_64", "-R", *command], cwd=work, timeout=30, check=True,
                   env=env | {"QEMU_SCOPT_SEALED_RANGES": ranges,
                              "QEMU_SCOPT_SEALED_THUMB_IT": "1",
                              "QEMU_SCOPT_SEALED_TRACE": str(work / "coverage.trace")})
    public = read_sc(cache, strict=True)
    units = public.units()
    assert any(u.record.pc == 0x0c004008 for u in units)
    base = public.header.code_address
    limits = {u.record.icount: u for u in units if u.record.pc == RESET}
    assert set(limits) == {1, 7}
    solo, = [u for u in units if u.record.pc == RESET + 2]
    def native(unit):
        return base + unit.record.tb_offset, base + unit.record.tc_offset + unit.record.tc_size // 2
    def check(pc, normal, short):
        for first in (True, False):
            check_lookup(work, command, env | {"QEMU_SC_SEALED": "icount", "QEMU_SC_IMMUTABLE_FIRMWARE": "1"},
                         pc, normal, short, first)
    check_contexts(work, command, env | {"QEMU_SC_SEALED": "icount"},
                   units, base)
    check(RESET, native(limits[7]), native(limits[1]))
    check(RESET + 2, native(solo), native(solo))
    private = work / "region.sc"
    other, = [u for u in units if u.record.pc == RESET + 4]
    sources = (solo, other)
    addresses = add_singleton_regions(public, sources, private)
    command[-1] = accel + str(private)
    for source, (descriptor, host) in zip(sources, addresses):
        check(source.record.pc, (base + descriptor, base + host), native(source))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        test(parser.parse_args().qemu.resolve(strict=True), Path(tmp))
    print("Flat host ownership and invalidation passed. "
          "Sealed deadline and region lookups passed both orders.")
