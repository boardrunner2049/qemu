#!/usr/bin/env python3
"""Write a native helper catalog from a scopt LLVM helper variant manifest."""
import argparse
import hashlib
import json
import re
from pathlib import Path

def generate(manifest):
    rows=json.loads(manifest.read_bytes())['variants']
    accepted=[]
    seen=set()
    for row in rows:
        if 'skipped' in row:
            continue
        name, symbol = row['helper'], row['symbol']
        if not re.fullmatch(r'helper_[a-zA-Z0-9_]+',name):
            raise ValueError('invalid helper name')
        prefix='scopt_spec_'+name
        suffix=symbol.removeprefix(prefix)
        operands=re.findall(r'_a([0-6])_i(32|64)_([0-9a-f]+)',suffix)
        if not operands or prefix+''.join(f'_a{i}_i{w}_{v}' for i,w,v in operands)!=symbol:
            raise ValueError(f'invalid specialization symbol {symbol}')
        values={i:int(v,16) for i,_,v in operands}
        if len(values)!=len(operands) or values!=row['constants'] or symbol in seen:
            raise ValueError(f'inconsistent binding for {symbol}')
        obj=manifest.parent/row['object']
        if hashlib.sha256(obj.read_bytes()).hexdigest()!=row['sha256']:
            raise ValueError(f'object digest mismatch: {obj}')
        for _,w,v in operands:
            if int(v,16)>=1<<int(w):
                raise ValueError(f'out-of-range binding {symbol}')
        seen.add(symbol)
        accepted.append((name,symbol,operands))
    if not accepted:
        raise ValueError('empty specialization catalog')
    names=sorted({name for name,_,_ in accepted}|seen)
    out=['/* Generated from the checked LLVM variant catalog. */','#include "tcg/helper-specialize.h"']
    out += [f'extern const char addr_{n}[] __asm__("{n}");' for n in names]
    out+=['const TCGHelperSpecialization tcg_helper_specialization_catalog[] = {']
    for name,symbol,bound in sorted(accepted,key=lambda e:(e[0],-len(e[2]),e[1])):
        widths=', '.join(f'[{i}] = {w}' for i,w,_ in bound)
        vals=', '.join(f'[{i}] = UINT64_C(0x{v})' for i,_,v in bound)
        out+=['    {',f'        addr_{name}, addr_{symbol}, "{symbol}",',f'        {{ {widths} }}, {{ {vals} }},','    },']
    out+=['};','static void __attribute__((constructor)) register_helper_catalog(void)','{',
          '    tcg_register_helper_specializations(tcg_helper_specialization_catalog,',
          '          sizeof(tcg_helper_specialization_catalog) / sizeof(tcg_helper_specialization_catalog[0]));','}']
    return '\n'.join(out)+'\n'

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest',type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    a.output.write_text(generate(a.manifest.resolve()))
