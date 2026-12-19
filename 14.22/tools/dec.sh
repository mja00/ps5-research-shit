#!/usr/bin/env bash
# dec.sh VA [VA...]  -> af + pdg each at given VAs on the kernel.elf
K=/home/matta/.t3/projects/ps5-exploration/14.22/kernel.elf
cmds=""
for va in "$@"; do
  cmds="${cmds}af @ $va; echo ---PDG $va---; pdg @ $va;"
done
rizin -q -e bin.relocs.apply=false -e analysis.verbose=false -e scr.color=0 "$K" -c "$cmds" 2>/dev/null
