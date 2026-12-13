#!/bin/zsh
# decompile.sh — headless Ghidra 12.2 batch decompile (any target binary)
#
# Usage:
#   decompile.sh <targets_list> [out_file] [max_bytes] [binary] [proj_name] [proj_dir]
#
#   targets_list   file of lines: <label>\t<0xADDR or symbol>
#   out_file       default: analysis/decompiled_sim/out_<stamp>.txt
#   max_bytes      per-function C truncation, default 60000
#   binary         default: b810i-analysis-handoff/firmware/iscsiTgt
#   proj_name      default: b810i_sim
#   proj_dir       default: analysis/ghidra_proj/b810i_sim
#
# Re-imports the binary each run (-overwrite) so results always track the
# file on disk. Import time scales with binary size (VxWorks ~7.7 MB + full
# DWARF is a few minutes).
set -euo pipefail

REPO=/Users/nigel/development/reverse-drobo
GHIDRA="$REPO/ghidra/ghidra_12.2_PUBLIC"
LIST="$1"
OUT="${2:-$REPO/analysis/decompiled_sim/out_$(date +%Y%m%d_%H%M%S).txt}"
MAXB="${3:-60000}"
BIN="${4:-$REPO/b810i-analysis-handoff/firmware/iscsiTgt}"
PROJ_NAME="${5:-b810i_sim}"
PDIR="${6:-$REPO/analysis/ghidra_proj/$PROJ_NAME}"
SCRIPTS="$REPO/analysis/ghidra_scripts"

export JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk-23.jdk/Contents/Home
export PATH="$JAVA_HOME/bin:$PATH"

mkdir -p "$PDIR" "$SCRIPTS" "$REPO/analysis/decompiled_sim"

"$GHIDRA/support/analyzeHeadless" "$PDIR" "$PROJ_NAME" \
  -overwrite \
  -import "$BIN" \
  -scriptPath "$SCRIPTS" \
  -postScript BatchDecomp.java "$LIST" "$OUT" "$MAXB" \
  > "$REPO/analysis/decompiled_sim/last_run.log" 2>&1

echo "EXIT=$? out=$OUT"
echo "--- summary ---"
grep -E "BatchDecomp:" "$REPO/analysis/decompiled_sim/last_run.log" || true
echo "--- emitted sections ---"
grep -E "^### " "$OUT" 2>/dev/null || echo "(no output)"
