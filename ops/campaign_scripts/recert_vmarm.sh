#!/bin/bash
# Stage and trace the certification fixture for the VM arm, inside the sandbox.
set -euo pipefail
PLUGIN=${PLUGIN:-/data/determinism/vmarm/paper_trace.vmarm.so}
LAUNCHER=${LAUNCHER:-/data/determinism/vmarm/guest_launcher_vmarm.exe}
FIXTURE=${FIXTURE:-ops/qemu/build/validation_fixture.exe}
BASE=${BASE:-/data/determinism/base_vmarm.qcow2}
STAMP=${STAMP:-ops/qemu/backend_validation.vmarm.json}
. "$(dirname "$(realpath "$0")")/recert_common.sh"
begin recert-vmarm
stage idle_ms.txt ops/qemu/fixture_idle_ms.txt
trace --profile vmarm
validate
