# Per-packer run parameters

Hand-written. Records which packers need non-default tracing parameters, what the
default does to them, and the evidence for each value.

**A packer that reports `UNRESOLVED_NO_UNPACKING_OBSERVED` on the defaults has not
necessarily resisted analysis.** Every packer in the table below produced that
verdict — marked eligible and complete — under at least one default, and typed once
the parameter was corrected. Check `paper_termination_reason` and
`host_idle_seconds` in `meta.json` before concluding anything about a packer.

## The four independent limits

They are separate mechanisms and are often confused:

| limit | set by | bounds | symptom when it binds |
|---|---|---|---|
| `LABEL_HOST_IDLE` | env → `--host-idle-seconds` | HOST seconds with no newly-serialised exec/write record | `two_minutes_idle_host_observed`, reported as a **normal completion** |
| `LABEL_HOST_TIMEOUT` | env → `--host-timeout` | total HOST seconds | `maximum_timeout_host`, ineligible |
| guest timeout | **baked into the image** by `stage_sample.sh <sample> <image> [timeout]`, default **300** | GUEST seconds | `maximum_30_minute_timeout`, ineligible |
| `LABEL_ICOUNT_SHIFT` | env → `--icount-shift` | virtual ns per instruction | no timeout; changes what the guest's own clock reads |

The guest timeout is the easiest to miss: it is written into the SYSTEM hive at
staging time, not passed at run time, so re-staging is required to change it.

It binds on packers that **wait**, not packers that **compute**. With
`icount sleep=on` the guest clock advances at real speed while the vCPU idles, so a
sleeping sample burns guest seconds while an executing one does not. telock's
payload B hit it at 2,598,959 executed blocks; obsidium reached 22,178,578 blocks
under the same 300s without coming close.

## Packers needing non-default parameters

| packer | parameter | default | needed | evidence |
|---|---|---|---|---|
| **telock 0.98** | `LABEL_HOST_IDLE` | 120 | **900** | Every certified rep stopped within a few hundred blocks of a fixed instruction (1291552 / 1291510 / 1291806 / 1291396 and 1117661 / 1118065 / 1118084) and reported "no unpacking observed", eligible and complete. It pauses deterministically and the 120s boundary cut it off mid-pause. |
| **telock 0.98** | guest timeout | 300 | **3600** | Payload B reached 2598959 blocks and 15 layers, then `maximum_30_minute_timeout`. Payload A finishes inside 300s; B is a slower binary. |
| **hyperion 2.3.1** | `LABEL_HOST_TIMEOUT` | 1200 | **45000** | Its stub brute-forces its own AES key before decrypting anything: `keyspace_loop` in `Src/Payloads/Aes/32/decryptexecutable.asm`, keyspace `key_space^key_length` = 4^6 = 4096. Adversarial review recovered this sample's key offline at index 452, i.e. **trial 453**, verified by checking every earlier candidate fails and that the plaintext re-encrypts to the ciphertext. At the measured throughput of 16 trials in 1200s that is ~34000s. 18000s would reach roughly trial 240 and fail. |
| **hxor_packer 0.1** | `LABEL_ICOUNT_SHIFT` | 2 | **0** | `runtimeDelay()` allows 550ms for a `Sleep(500)` measured with `GetTickCount`. Overshoot scales with virtual-ns per instruction. Mapping executed blocks onto the sample's symbols: at shift=2 `0x401afa` executes (detected, bails); at shift=0 `0x401b05` executes (passes) and `unpackFiles`/`LoadEXE` are entered. |
| **hxor_packer 0.1** | `LABEL_HOST_IDLE` | 120 | **900** | At shift=0 alone the run is truncated mid-`Sleep(500)` before the comparison is ever reached — neither branch appears in the trace. Both parameters are necessary; neither is sufficient. |
| **alushpacker 1.0.0** | `LABEL_HOST_IDLE` | 120 | **900** | Ran with the default and ended on the idle boundary at 58k–165k blocks having mapped its payload but not executed it. |
| **armadillo 252b2** | `LABEL_HOST_IDLE` | 120 | **900** | 11.4M executed blocks per rep at idle=900. |
| **obsidium 1.5.2.11** | `LABEL_HOST_IDLE` | 120 | **900** | 22.2M executed blocks per rep. |

## Settings that produced the current labels

| condition | idle | host timeout | guest timeout | icount shift | result |
|---|---:|---:|---:|---:|---|
| alushpacker 1.0.0 | 900 | 5400 | 300 | 2 | **TYPE_I**, 6/6 exact consensus |
| telock 0.98 | 900 | 9000 | 300 / 3600 | 2 | **TYPE_V-F**, 15 layers |
| armadillo 252b2 | 900 | 9000 | 300 | 2 | TYPE_IV (payload A) |
| obsidium 1.5.2.11 | 900 | 9000 | 300 | 2 | TYPE_VI-F (payload A) |
| hyperion 2.3.1 | 900 | 45000 | 3600 | 2 | running |
| hyperion 1.2 | 900 | 45000 | 3600 | 2 | running |

## Non-timeout environment fixes that were also required

Neither is a parameter, but both produced verdicts indistinguishable from a broken
packer:

- **VC++ redistributable** absent from the guest. Any MSVC-built stub importing
  `VCRUNTIME140.dll` failed import resolution before its entry point:
  `exec_events=0`, `no_execution_launch_failed`. alushpacker went from 0 to
  58k–165k blocks once installed. See `ops/qemu/install_guest_vcredist.sh`.
- **No standard handles.** `STARTUPINFO` was zeroed with no `STARTF_USESTDHANDLES`
  and `bInheritHandles=FALSE`, so every sample ran with no stdin/stdout/stderr.
  alushpacker mapped its payload and then hung in a CRT print, never reaching its
  payload entry. With real handles it types TYPE_I.

## Not pinned, deliberately

`host_timeout` and `host_idle_seconds` are NOT part of the backend identity. They
bound how long we watch, not how the guest behaves, and truncation is already
reported through `paper_termination_reason` and `bounded_observation`.
`icount_shift`, `icount_sleep`, `cpu_model` and `guest_smp` ARE pinned — they change
what the guest experiences, and hxor is the proof.


## Backend profiles (certified tracing parameters)

A profile in `ops/qemu/profiles/<name>.json` supplies the tracing parameters AND
names the stamp that attests to them. `run_condition_matrix.py` resolves
`profiles/<name>.validation.json` and passes it as `--validation-stamp`, so a
non-default profile is checked against its OWN certification instead of the
default one. Without that, every non-default run fails on
`backend_identity_mismatches` — which is exactly why the first six `hxor_packer`
reps at `icount_shift=0` came back ineligible.

| profile | icount_shift | icount_sleep | smp | certified | used by |
|---|---|---|---|---|---|
| `default` | 2 | on | 2 | full | everything else |
| `slow-timer` | 0 | off | 2 | full | `hxor_packer 0.1` |

`slow-timer` exists because `hxor_packer 0.1` measures `GetTickCount()` around
`Sleep(500)` and refuses to unpack if the delta exceeds 550 ms. Measured deltas:
578/672/734 at shift=2, 593 at shift=1, and 515-656 at shift=0/sleep=off, which
clears the threshold in roughly one rep in four. See `docs/HXOR_TIMING_RESEARCH.md`.

**`slow-timer` requires `LABEL_HOST_IDLE >= 1800`** (we use 2700). At `shift=0` a
guest `Sleep(500)` needs ~500M retired instructions and emits no monitored
execution, so a shorter idle window terminates the run inside the sleep.

### Tracing parameters are part of the backend identity

`icount_shift`, `icount_sleep`, `cpu_model` and `guest_smp` are pinned in the
stamp alongside the qemu/plugin/launcher/fixture/ntdll/profile hashes.
`validate_fixture_trace.py --meta <run meta.json>` attests them from the run that
actually produced the fixture trace, cross-checking that run's binary hashes
against the binaries being certified so parameters cannot be attested from a
different run.


## Conditions typed on maximum observed complexity

These three cleared their labels only after the parameter work above, and none
reached exact consensus. The rep distribution is part of the evidence and should
be read with the label.

| condition | label | reps observing | note |
|---|---|---|---|
| `hxor_packer 0.1` | TYPE_I | 1 of 6 | clears its own 550 ms timing gate ~25% of runs |
| `hyperion 2.3.1` | TYPE_I | 5 of 6 | exec counts agree to a few hundred events per payload |
| `hyperion 1.2` | TYPE_I | 2 of 6 | **payload A only** — payload B ran ~21k blocks in all 3 reps |

`hyperion 1.2` is the weakest of the three. Payload B's ~21k exec events against
payload A's 102M is the signature of a sample exiting immediately, not of the
packer behaving differently, so payload B needs rerunning with
`LABEL_DELETE_TRACE=0` and `LABEL_PLUGIN_ARGS=file_io_payload=256` to read what it
prints before that label is relied on.

Update 2026-12: payload B (`5e519e816087…`) was a bad file. It is named Audacity but
holds `basename`, packed into the wrong image size, so it crashed. Those runs are not
evidence. The current 1.2 label comes from the later 30B runs of `comm` and `cksum`;
see `PACKER_RELABEL_2026-11.md`.

One `hyperion 1.2` payload-A rep ran correctly (102,393,198 exec, eligible, clean
termination) but produced no classification, and `run_condition_matrix.py` deleted
its trace anyway — the classifier is invoked with `check=False`, so a failure on a
very large trace is silent and unrecoverable. It abstained.
