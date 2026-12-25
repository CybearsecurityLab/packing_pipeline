#!/bin/bash
# PEzor wrapper for packer_runner
# Usage: pezor_wrap.sh <flags...> <input> <output>
# Runs PEzor on Linux, or inside WSL (Ubuntu-26.04) on Windows, and moves the output to the specified location.

PEZOR_DIR="/opt/PEzor"
export PATH="/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin:/root/go/bin:$PEZOR_DIR:$PEZOR_DIR/deps/donut:$PEZOR_DIR/deps/wclang/_prefix_PEzor_/bin"
export HOME="/root"
export GOPATH="/root/go"

# /tmp in WSL2 is a RAM-backed tmpfs (~4 GB). PEzor + donut write large
# shellcode/build dirs via mktemp, and with many parallel workers this fills
# tmpfs instantly -> "No space left on device" and mass packing failures.
# Redirect all mktemp activity (this wrapper AND PEzor.sh's internal calls)
# to the large root disk. /var/tmp persists across reboots, so prune our own.
export TMPDIR="/var/tmp/pezor"
mkdir -p "$TMPDIR"
find "$TMPDIR" -mindepth 1 -maxdepth 1 -mmin +2880 -exec rm -rf {} + 2>/dev/null   # left by killed jobs

# Parse: last two args are input and output, everything else is PEzor flags
ARGS=("$@")
NUM_ARGS=${#ARGS[@]}
OUTPUT="${ARGS[$NUM_ARGS-1]}"
INPUT="${ARGS[$NUM_ARGS-2]}"
FLAGS=("${ARGS[@]:0:$NUM_ARGS-2}")

echo "[pezor_wrap] Input:  $INPUT"
echo "[pezor_wrap] Output: $OUTPUT"
echo "[pezor_wrap] Flags:  ${FLAGS[*]}"

# PEzor.sh does not quote $BLOB internally, so any space in the filename
# causes it to fail. Symlink the input to a temp path with no spaces.
TMP_DIR=$(mktemp -d)
# PEzor.sh never deletes its own mktemp folder (about 8 times the input size): put it inside ours.
export TMPDIR="$TMP_DIR"
EXT="${INPUT##*.}"
SAFE_INPUT="$TMP_DIR/input.$EXT"
ln -s "$INPUT" "$SAFE_INPUT" 2>/dev/null || cp "$INPUT" "$SAFE_INPUT"

cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

# Run PEzor against the space-free temp path
"$PEZOR_DIR/PEzor.sh" "${FLAGS[@]}" "$SAFE_INPUT" || exit 1

# PEzor creates {input}.packed.exe next to the input
PACKED="${SAFE_INPUT}.packed.exe"
if [ -f "$PACKED" ]; then
    # On a full disk the copy ends early: such a file must not look like a result.
    if ! cp "$PACKED" "$OUTPUT" || ! cmp -s "$PACKED" "$OUTPUT"; then
        rm -f "$OUTPUT"
        echo "[pezor_wrap] ERROR: could not copy the output completely"
        exit 1
    fi
    echo "[pezor_wrap] Success: moved $PACKED -> $OUTPUT"
else
    echo "[pezor_wrap] ERROR: Expected output not found: $PACKED"
    ls -la "$TMP_DIR"/*.packed.* 2>/dev/null
    exit 1
fi
