# Lessons learned: benign packer campaign (November 2026)

Living document, updated as the campaign closes. Last update: 2026-11-29 (all typed; EMBER started).

**Scope.** These lessons come from re-typing the 105 benign packer conditions with the deterministic Ugarte classifier. They cover what went wrong, how each problem was found and fixed, and what each one means for the EMBER 2024 and malware campaigns that follow.

**Status at this update**
- All 105 conditions are typed. Each Type is deterministic, measured on neutral payloads, agreed by every run, and backed by runs that end cleanly. No label is inherited.
- astral_pe's TYPE_0 is dynamic.
- alienyze is typed by exact consensus in the VM arm.
- Final labels are committed in 8f690d1 (`docs/PACKER_RELABEL_2026-11.md`).
- EMBER started on 2026-11-29 at 04:53 via `ember_gated.sh`:
  - certified lane on `snap_quiet` with the trace tap;
  - VM arm on `snap_vmarm_quiet_dismiss`, launcher b3ca3251.

---

## 1. The guest environment is part of the measurement

**What happened**
- Both guest snapshots were captured 4–11 guest minutes after boot. Windows post-boot work (SysMain, Search, Update, .NET ngen, maintenance) kept both vCPUs at 100% during every run.
- `Sleep(500)` measured 578–797 ms, and `Sleep(16)` measured 187 ms.
- hxor_packer's stub checks `Sleep(500) > 550 ms` and treats that as a sandbox. It never unpacked, so the condition looked untyped.
- A quiet guest fixed this: services disabled offline, a 1-hour boot (guest clock 43 min rather than 3:48), and both arms re-certified.
  - Sleep timing became 500–547 ms.
  - hxor typed TYPE_I.
  - Cold-boot certification dropped from hours to about 20 minutes.

**What it changed.** The Type of several packers changed with the guest, though each guest was deterministic:
- petite 2.4: IV → III
- obsidium 1.5.2: IV → VI-B
- armadillo 2.52b2: IV → I

**For EMBER and malware**
- Run only on the quiet snapshots: `snap_quiet` (certified) and `snap_vmarm_quiet` (VM arm). `.env` and `ember_gated.sh` already point there.
- A busy guest is a sandbox tell. Malware with timing checks (sleep-skew, GetTickCount deltas) would evade on the old guest, and so would loaders like hxor.
- Verify every new snapshot with `ops/qemu/sleep_probe.c` before use. Build snapshots with no campaign running, because the boot wait is in wall-clock time.
- A Type is a property of (sample, guest). Report the guest image ID with every verdict. The runner already records `guest_image`.

## 2. Payload choice contaminates the packer's Type

**What happened**
- 12 conditions had been labeled from pairs that included installer payloads (NSIS, Inno Setup).
- Installers write their own code and then execute it, so the Type measured packer plus installer. The bare originals measured NSIS 2.46 → TYPE_I and Inno Setup 5.4.2 → TYPE_VI-F on their own.
- amber_v2.0's "packed" samples were the bare installers and had never been packed.
- Selection was restricted to neutral `_portable_` console payloads (`LABEL_NEUTRAL_ONLY=1`). New samples were built where none existed:
  - Amber 2.0 was built from 2018 source.
  - PEzor 3.3.0 ran in a scratch directory on Linux.
  - Themida, the UPX Scramblers, WinUpack, yoda's Crypter/Protector, nspack and alienyze were packed in a QEMU Windows packing VM (`/data/packvm`).
- Every output was verified as genuinely packed.
- All 8 neutral originals measure no write-then-execute when run bare.

**For EMBER and malware**
- Malware cannot use neutral payloads. Its payload *is* the sample. An EMBER Type therefore describes the whole binary (packer + payload + any second-stage dropper or installer), not "the packer".
- Report EMBER Types as whole-sample complexity. Do not map them back to a packer name.
- EMBER's `packer_label` is static metadata only. It must never be used to infer or "correct" a Type (see §6).
- NSIS/Inno-wrapped malware (the EMBER `nsis` label) will show installer layers on top of the payload's own. Keep `/S /NCRC` so the installer proceeds non-interactively. Expect TYPE_I or higher from the installer alone.

## 3. Some Types depend on how long the payload lives

**What happened**
- Amber 2.0's Go runtime threads keep running stub code alongside the payload. A payload that stays alive (cat, chmod and bc wait on stdin) accumulates interleaving and classifies TYPE_IV. `basename` exits at once and classifies TYPE_II, which is an under-observation.
- WinUpack sits on the III/IV boundary: 7 of 8 payloads are TYPE_IV and bc is TYPE_III. All share the same cyclic 3-layer structure, but the tail-transition and interleaving heuristics flip by payload.

**For EMBER and malware**
- Short-lived samples, those that exit, crash or need arguments, can under-report Type. Record the termination reason with every verdict, and treat `all_monitored_processes_exited` with a low frame count as a lower bound.
- Boundary cases are expected. Record per-sample evidence: frames, transitions, the interleaving and tail flags. Do not collapse these to a single label without it.

## 4. Crash-terminated runs cannot support a Type

**What happened**
- yoda's Crypter 1.3 unpacked, in 4 layers, then crashed on most payloads. The crashing runs gave TYPE_II and TYPE_IV, depending on where the crash landed. Every run that ended cleanly gave TYPE_II.
- amber_v2.0's first TYPE_IV pair also came from crashing runs.
- Fix: `label_all` treats a payload whose runs end in `unrecovered_exception*` as a dud and swaps it, and the gate rejects consensus built on crashed runs. Several crashing payloads meant the attempt limit had to be raised (`LABEL_MAX_ATTEMPTS=8`).

**For EMBER and malware**
- Much malware crashes under analysis: environment checks that deliberately crash, missing dependencies, anti-debug faults.
- `label_malware_types.py` now records any verdict with a rep that ended in `unrecovered_exception*` as `type_source: crashed`, with no Type. The Types the crashed reps would have had are kept in `crashed_rep_types`.
- `crashed` is a finding, not an infrastructure failure: `--rerun-failed` leaves it alone, but `--from-untyped` sends it to the VM arm, because a deliberate crash can be an evasion response.
- Report how many samples are typed versus crashed.

## 5. Budgets must follow the packer, not a fixed tier

**What happened**
- Hyperion brute-forces its own AES key at runtime: 4,096 keys, about 6M instructions per try. The source (`decryptexecutable.asm`) together with an offline key search showed 2.3.1 needs about 23B instructions, beyond the 1B and 2B tiers. Both versions typed TYPE_I at 30B.
- kkrunchy's context-mixing decompressor needed 2B for PuTTY puttygen.

**For EMBER and malware**
- The 1B sample budget (200e9 guest cap) will leave slow decryptors and brute-force stubs untyped. These look identical to "no unpacking".
- Before concluding "no unpacking", check the termination reason. Budget-bound samples need a higher tier, not the VM arm.
- At 30B a raw trace is about 1 TB. That is only practical with the trace tap (§7).
- The whole-guest instruction cap matters as much as the sample budget.
  - A sample that loops in exception handling (yoda's Protector) never executes new code, and never reaches the sample budget.
  - Only the guest-wide cap ends it. The neutral re-runs briefly used 1e12, and such runs went 8+ hours.
  - Keep the standard pairs: 100M with a 20e9 guest cap, 1B and above with 200e9. EMBER's `ember_gated.sh` uses 200e9.

## 6. Labels must come only from current runs

**What happened**
- `finalize` carried the previous manifest label forward when new runs decided nothing, and `label_all` reported it as fresh consensus.
- exe32pack's committed TYPE_IV and molebox's quiet-campaign TYPE_IV were inherited this way, and all their runs were UNRESOLVED.
- Fix: only TYPE_0 may be carried forward (finalize, 3b9ac5b). Any other label must come from the runs being finalized (e07c225). The gate requires every run to equal the label.
- TYPE_0 is now assigned dynamically by `ops/qemu/dynamic_type0.py`. Every run must show:
  - no write-then-execute;
  - a natural end;
  - executed image blocks that match the original payload's bytes at the same RVA (at least 95%).
- Controls: a bare original passes; a PEzor-packed run fails all three checks.
- astral_pe 1.6.0.0 (neutral basename + bc, 1B tier, all 6 runs): TYPE_0, with 99.1% and 100% of executed image code matching the original. Only Astral's entry-point stub differs.
- The 100M tier's 20e9 guest cap stopped the runs before they could idle, so the 1B tier was needed for the natural end.
- No label in the corpus is inherited any more.

**For EMBER and malware.** The TYPE_0 rule needs the original payload, which malware never comes with. EMBER cannot be assigned TYPE_0; report "no unpacking observed" instead. Never seed a verdict from a previous run, a static name, or `packer_label`. Every EMBER and malware Type must be derivable from that verdict's own `rep_diag`.

## 7. Trace volume is an engineering limit

**What happened**
- At 1B instructions, 11 of 19 EMBER samples hit the 60 GB trace cap. Throughput was about 4 samples per hour.
- The trace tap fixes this (`run_trace.py --trace-tap`, `MALWARE_TRACE_TAP=1`). The plugin writes into a FIFO, which zstd compresses to about 2% of the raw size. The raw SHA-256 and the summary are kept, and the host idle watcher is fed from a status file.
- The tap is byte-identical to a plain trace (summary line excluded) on a Themida sample.
- Found by running it: a classifier error on a truncated trace re-opened the FIFO and hung for 3 hours. On a FIFO, errors now fail cleanly instead (870fd7b).

**For EMBER and malware**
- Run with the tap on; `ember_gated.sh` sets it.
- The 60 GB cap now applies to compressed size, which covers roughly 3 TB raw. The separate 250 GB large lane is no longer needed.
- Any reader of the trace must read it once, front to back.

## 8. Harness hygiene

- **Orphaned guests.** Killing a runner leaves its own-session `run_trace` children alive. Kill the process groups and the `malwarerun` QEMUs (4 orphaned EMBER guests were found).
- **Runners killing each other's guests.** `reap_orphans()` used to kill every `malwarerun` QEMU, so one runner's start or exit killed another runner's guests. It is now scoped to the runner's own scratch directory. Concurrent runners need distinct `MALWARE_SCRATCH` and `CORPUS_RUNLOCK` values.
- **Lost evidence.** `run_pair` cleared the runs directory before every attempt, which destroyed the evidence behind sample splits. Attempts are now archived under `<tag>.attempts/<n>/`.
- **Pipelines must gate on results, not exit codes.** `after_packers.sh` started EMBER because stage 1 returned 0 while 6 conditions were still untyped. `ember_gated.sh` now refuses unless `packers_all_typed.py` passes.
- **`compare_arms`** called budget-bound runs `evasion_confirmed` because their execution counts differed. Both arms run the same budget, so that is not evidence of evasion.
- **The VM arm ignored the delivery CD's control files.** In user-session mode, `vmarm_fetch` copies the sample from the CD itself and never read `ARGS.TXT` or `DISMISS.TXT`. EMBER's NSIS `/S /NCRC` would have been silently dropped in every VM-arm run. Fixed in launcher 91e160b3. Test every control channel in both arms, by checking the launched command line or the effect.
- **Chains must check that each step did its work.** One VM-arm step exited instantly because its run directory did not exist, and the machine sat idle for about two days before anyone noticed. Check that a step produced output, not just its exit code.
- **Host `wc -l` dies with SIGILL.** The host is a Xen PV guest that hides AVX, but coreutils `wc -l` still takes its AVX2 path, so `ls | wc -l` prints nothing useful. It has failed this way since boot (29 traps, all `wc`). QEMU and the plugin are unaffected. Count in Python instead.
- **`--rerun-failed` only acts at startup.** Failures are re-queued only when the runner starts, so failures during a pass are never retried before the next stage. EMBER's first `failed:classify_failed` (`4376c7ba…`, VMProtect+NSIS, 230M write events) was the Rust core failing a 30.6 GB allocation under the 48 GB `RLIMIT_AS` cap (`MALWARE_CLASSIFY_MEM_GB`). The trace is not retained, so it needs a full re-run. `ember_after_certified.sh` now waits for the certified runner and runs a retry pass with a 96 GB cap before the VM arm. Every pass needs a retry pass after it, with the resource cap that failed raised.
- **`quit` then SIGTERM one second later kills the plugin's final flush.** `_graceful_quit` returned about 1 s after sending `quit`, and every caller sent SIGTERM straight away. Three EMBER Themida/NSIS runs (by 2,179 samples) came back with `qemu_return_code -15`, no summary (`backend_failure_no_summary`) and every integrity channel failed, so they were `failed:classify_failed`. The plugin's exit work on a long run, written through the tap's FIFO, takes longer than a second. `run_trace.py` now waits up to `PAPER_QUIT_FLUSH_SECONDS` (300 s) for QEMU to exit after `quit` before signalling it. This only affects host-side shutdown; guest execution is unchanged. The retry pass re-runs the three samples.
- **Retry pass results (EMBER, Dec 4).** All three samples that had lost their summary to the early SIGTERM got results on retry (two TYPE_IV, one no unpacking), which confirms the quit-wait fix. The three classifier memory failures (VMProtect+NSIS ×2, Enigma; 92M–289M write events) failed again at 96 GB. Each requested exactly 61,203,283,984 bytes = 2^30 × 57 + 16, which is a hashbrown table growing to 2^30 buckets of 56-byte entries. The earlier 30.6 GB failure was the same table at 2^29. The table holds more than about 470M entries and needs about 92 GB at peak during the resize. They need one classification at a time with a cap of at least 160 GB, or a more compact structure in `classifier_rs`. The lost traces and truncated images were unchanged on retry, as expected for deterministic runs.
- **Hard limits stall runs.** Very slow GUI samples (puttytel, yoda's Protector) never idle and never reach their budget. Bound them with a host timeout that matches the budget, and prefer console payloads.

## 8b. Demo builds and interactive dialogs

**What happened**
- Alienyze 1.4 (demo) shows a nag MessageBox before unpacking: "This message won't appear in the registered version!"
- In the certified lane nothing clicks OK, so every run idles about 4.7M blocks in with no unpacking.
- In the VM arm the dialog is dismissed and the process exits 738 blocks later, still without unpacking. Its wrapper settings (Debugger, VM and Integrity detection set to Terminate) are the likely cause.
- `compare_arms` reported `evasion_confirmed` from the termination divergence. Its only CPUID evidence came from `bcryptprimitives.dll`, the system RNG, so the divergence is real but its cause is the dialog plus a detection exit, not hypervisor detection.
- The diagnostic build with detections off also waits on the nag, so the demo nag alone blocks unpacking.
- Fix: a delivery-CD flag (`DISMISS.TXT`, `LABEL_SAMPLE_DISMISS=1`) makes the launcher press OK on dialogs owned by the sample's job.
  - A first version that only posted `WM_COMMAND IDOK` did not close the box. In session 0 the dialog it found had no `IDOK` child.
  - The working version clicks every child button, then posts `IDOK` and `WM_CLOSE`. It was verified with a MessageBox probe: the trace shows `MessageBoxA` returning.
  - Only flagged runs use it, so no other condition's behavior changes.
- Result: with detections off and the nag dismissed, all 4 GUI payloads unpack (TYPE_I, 2 layers), so the nag was the only blocker. With the corpus wrapper's Terminate detections, the stub still stops after the nag. One of its Debugger, VM or Integrity checks fires in the certified lane, so this is real detection and a VM-arm case.
- The VM-arm helper, which runs in the user session, now applies the same dismissal when the launcher passes `dismiss=1` in its job handoff.
- In the VM arm, 6 of 7 payloads' nags were still not dismissed. A debug log showed `ERROR_ACCESS_DENIED` on every click and post.
  - The cause is UIPI: a medium-integrity helper cannot message the window of a higher-integrity (elevated) sample.
  - The helper now runs with the elevated linked token (launcher b3ca3251).
  - **For EMBER:** before this fix, window captures of elevated malware were also incomplete, because a non-elevated helper cannot read the text of elevated windows.

**For EMBER and malware**
- Interactive dialogs block the trace and look like "no unpacking". Installers, nag screens, EULAs and error boxes all do this.
- The VM arm's window capture (`windows.txt`) is the tool that found this one. Keep it on.
- Check window titles before concluding "no unpacking" or "evasion".
- An `evasion_confirmed` verdict needs its evidence read: the module that issued each check, and the termination of each arm.

## 9. Checklist before starting EMBER

1. `packers_all_typed.py` passes: all 105 conditions are typed or excluded with a documented reason.
2. The relabel report and manifests are committed. No manifest carries an inherited label except astral_pe's source-review TYPE_0.
3. `.env` points at `snap_quiet`. `ember_gated.sh` uses `snap_vmarm_quiet` and `MALWARE_TRACE_TAP=1`.
4. Crash-terminated EMBER runs are reported as `crashed`, not typed (done, see §4).
5. Verdicts carry `guest_image`, the termination reason, payload-lifetime evidence and the evasion detector output.
6. Budget-bound EMBER samples go to a higher tier before the VM arm (done: `budget_tier.py`, called by `ember_gated.sh`; 5B sample and 1e12 guest instructions by default).

## 10. VM-arm comparison on EMBER

**What happened**
- In the first 52 VM-arm verdicts, 9 were `evasion_confirmed`. Seven of the nine are NSIS.
- In every one, the VM-arm analysis found no evasion: `evasion_suspected` false, no medium- or high-tier evidence.
- The "red checks" were about 100 CPUID calls from the sample. That is what normal runtime CPU-feature detection looks like.
- Six of them hit the instruction budget in both arms with nearly equal exec counts (for example 239.3M vs 238.1M). The verdict came only from `layers_only_in_vm_arm`: 2–4 layers in the VM arm against 1 in the certified lane.

**Why it matters**
- The two arms differ in more than VM artifacts. The certified lane launches from session 0; the VM arm launches from an elevated user session with a desktop.
- NSIS installers behave differently with a desktop, so a layer difference with no detection signal is a launch-context difference, not evasion.
- `compare_arms.compare()` treats any VM-arm Type or extra layer as `evasion_confirmed`.

**For EMBER and malware**
- Do not report `evasion_confirmed` from `type_only_in_vm_arm` / `layers_only_in_vm_arm` unless the VM arm shows an evasion signal. Call the rest `environment_divergence`.
- All the fields needed are stored in each verdict's `arm_comparison` and `rep_diag[].evasion`, so the outcome can be recomputed after the run without tracing again.
- For malware, either make the arms differ only in VM artifacts (same launch path) or keep this distinction.

## 11. EMBER results (finished 2026-12-05 19:49)

- **Certified lane, 5,080 samples at 1B:**

  | Outcome | Samples |
  |---|---|
  | dynamic Type | 4,241 |
  | unresolved | 772 |
  | truncated image | 35 |
  | crashed | 22 |
  | would not launch | 7 |
  | `failed:classify_failed` (classifier hash-table growth) | 3 |

  The retry pass reproduced every deterministic failure and typed 3 of the 6 earlier classifier failures.
- **VM arm, 690 untyped samples:**

  | Outcome | Samples |
  |---|---|
  | unresolved | 656 |
  | crashed | 23 |
  | dynamic | 10 |
  | failed | 1 |

  By arm comparison: `genuine_no_unpacking` 297, `inconclusive` 180, `virtualization_suspected` 157, `evasion_confirmed` 56 (see §10).
- **Throughput:** 38–39/h certified with 11 guest slots; 26–33/h VM arm. CPU was about 75% used and RAM about 30%, so 14 slots would have been about 25% faster.
- **The pipeline stopped with nothing queued.** The machine sat idle for about 41 h before the next check-in noticed. Chain any follow-up work (here, the memory retries) onto the pipeline itself.
- **Memory retry at a 192 GB cap, one classifier at a time:** 5869f52973 got TYPE_VI-F and 6a45de9005 was `unresolved`. 4376c7ba69 (vmprotect|nsis, 230M write events) failed again: the table grew to 2^31 buckets (2^31×57+16 = 122,406,567,952 bytes), about 183 GB at the resize peak. Each larger cap only buys one more doubling. The classifier needs a compact page table, not more memory. At 300 GB, 4376c7ba69 completed as `unresolved` after about 3 h. The VM-arm sample 30cb3108c3 hit the same 2^31 table at 192 GB. At 300 GB it completed as TYPE_V-F (`evasion_confirmed`, budget-bound in both arms, 1 certified layer against 2). EMBER now has no failures. Certified: 4,242 dynamic, 774 unresolved, 35 truncated, 22 crashed, 7 would not launch. VM arm: 656 unresolved, 23 crashed, 11 dynamic.

## Open items

- §9 item 6 is not implemented yet. `ember_gated.sh` sends every untyped EMBER sample straight to the VM arm. Budget-bound samples should get a higher tier first.
- Record per-sample Type distributions for boundary packers (WinUpack, Amber) in their manifests.
- EMBER trace loss: 22 of 1,229 samples (1.8%), and 6 of the last 150. 13 are the `mapped_files` channel, nearly all NSIS or Enigma runs that hit the 1B budget with 200M+ exec events. The rest are `file_io`, `unmap_and_free`, a missing stop marker, or a launch failure. In `paper_trace.c`, `mapped_file_location()` returns ERROR when the VAD lookup or a read of the subsection, control-area or file-object chain fails, or when no subsection covers the prototype PTE. The result is cached per page, so one bad page counts once per executed block (36k–90k failures can come from a few pages). The runs are deterministic, so `--rerun-failed` will reproduce them. To fix it, build a separate debug plugin that logs the failing VA and the step that failed, and replay one sample (`3a03ef1bf1…`). The certified plugin must not change mid-campaign.
- EMBER at 429 samples: 110 of 112 `nsis` samples got `/S /NCRC`. The other two contain no NSIS data block (`\xef\xbe\xad\xdeNullsoftInst`), only stub strings, so no arguments is correct. Both idled with no unpacking. The packer label says NSIS, but the file is not a working installer.
- Fix the line endings of Themida's `custom_vms/*.vm` in the packers repo (`-text` gitattribute).

## 12. Move to a small VM (2026-12-23)

- **Classifier memory.** Per-byte hash tables became 4 KB pages of run-length records. Output was byte-identical on 132,000 generated traces. Synthetic peaks of three runs each: sequential writes 1,276 MB to 12 MB, stack-like 192 MB to 50 MB, scattered 4-byte writes 703 MB to 260 MB. Scattered writes gain least. The four samples that needed 192–300 GB have not been re-run yet.
- **Xen never contained QEMU.** QEMU ran in dom0. See `ISOLATION.md`.
- **bubblewrap fails on Ubuntu 24.04** for ordinary accounts, because AppArmor restricts unprivileged user namespaces. The old `--confine` path would have failed every run.
- **`TemporaryFileSystem=/` in systemd is silently ignored.** The real root stayed visible. `RootDirectory=` on an empty directory works. Test a sandbox by trying to escape it.
- **systemd's `@system-service` list allows `io_uring`.** It must be removed separately.
- **AppArmor needs the `k` permission on read-only disk images.** QEMU locks them; without it every run fails at resume.
- **Ending a run by signal could orphan QEMU** when it belonged to another account: `terminate()` raised `PermissionError` before any metadata was written. Ctrl-C also let every queued sample run on.
