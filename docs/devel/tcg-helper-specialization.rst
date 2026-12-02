TCG helper specialization
=========================

The Linux x86-64 ARM system emulator can link an external catalog of
native QEMU helper variants. Each variant has the original System V ABI
and specializes particular integer arguments. Build the variants from the
matching QEMU source, configuration and host target.

Give the build an ELF relocatable object containing the catalog and all its
referenced functions::

  ../configure --target-list=arm-softmmu \
      -Dtcg_helper_spec_object=/absolute/path/to/helper-catalog.o

The catalog generator consumes the scopt helper-variant manifest and
validates the object digests and encoded argument bindings::

  python3 scripts/tcg-helper-specialization-registry.py variants.json --output catalog.c
  cc -fPIC -Iinclude -c catalog.c -o catalog.o

Link the catalog with all admitted objects using ``cc -r`` to produce the
object given to configure. For example, the input objects may be listed
in a linker response file as ``cc -r -o helper-catalog.o catalog.o @variants.rsp``.
The default build uses the ordinary helpers and requires no catalog.

Set ``QEMU_TCG_HELPER_SPECIALIZE=on`` to select variants. The default is
``off``. During register allocation, the translator checks the actual target,
signature and constants proved by TCG for that call. Of multiple matching
variants in a catalog with global selection, the one with the most bound
arguments takes priority. All remaining calls use the ordinary target. The
emitted native call uses the original ABI,
including helper flags and recovery convention. The decision occurs once
when translating the block and adds no argument test to the executed code.

To select individual translation sites, supply a ``selected_sites`` array in
the same manifest. Each row names one admitted variant symbol and provides the
integer fields ``pc``, ``cs_base``, ``flags``, ``cflags`` from the captured
SuperCache record plus the zero-based ``ordinal`` of the emitted TCG call
within the TB. Count every ``INDEX_op_call`` after TCG optimization and
liveness. The first four fields identify the TB translation context for that
firmware. PC-relative TBs can serve multiple guest virtual addresses and
cannot be selected by this policy.

The generated registry embeds the selected sites in the QEMU executable.
An exact site selects its designated symbol only when its original helper and
TCG-proven constants agree. Other sites, including sites with identical
arguments, use their ordinary helpers. An empty array selects zero sites.
Omitting the field enables global matching by helper and arguments.
Changing the table requires relinking QEMU and capturing with that build.

Use the same executable and mode to produce and restore a SuperCache.
The runtime signature incorporates the setting. SCM RUN_INFO flag bit 2
records enabled mode. The helper metadata identifies the exact emitted
symbol and target address with the original TCG typemask and flags.

For translation diagnostics, set ``QEMU_TCG_HELPER_SPECIALIZE_STATS`` to a
JSON output filename. The ``emitted_call_sites`` count measures native calls
produced by translation, including any retranslations. Use helper execution
profiles to measure how often emitted or restored calls run.
