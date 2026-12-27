#!/bin/bash
# Stage and trace the certification fixture for the certified lane, inside the sandbox.
set -euo pipefail
PLUGIN=${PLUGIN:-/data/determinism/paper_trace.final1.so}
LAUNCHER=${LAUNCHER:-/data/determinism/guest_launcher.args.exe}
FIXTURE=${FIXTURE:-ops/qemu/build/validation_fixture.exe}
BASE=${BASE:-/data/determinism/base_redist.qcow2}
STAMP=${STAMP:-ops/qemu/backend_validation.json}
. "$(dirname "$(realpath "$0")")/recert_common.sh"
begin recert-certified
stage idle_ms.txt ops/qemu/fixture_idle_ms.txt
trace
validate
