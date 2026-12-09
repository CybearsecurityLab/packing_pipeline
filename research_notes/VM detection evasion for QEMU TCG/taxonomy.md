# VM / Emulator / Sandbox Detection Taxonomy (2024-2026), focused on QEMU TCG

Target: QEMU TCG (no KVM), `-icount shift=2,sleep=off`, `-cpu qemu64`, 2 vCPU, 4 GB, Win10 x64, no network, SeaBIOS + i440fx, IDE disk + CD-ROM, sample at `C:\Panda\sample.exe` launched by a custom service.

Source-code note: QEMU source citations point to upstream GitLab paths. The quoted values were also checked against the local tree `/data/determinism/qemu-det-src` (VERSION 11.0.90, HEAD `eca2c16 Update version for v11.1.0-rc0 release`). Line numbers refer to that tree. Where only the local tree was inspected, this is stated.

## Framing: taxonomies and prevalence

### Takeaway
MITRE ATT&CK still groups the field into three sub-techniques: system checks, user-activity checks and time-based checks. Industry data puts T1497 among the most common techniques in 2025. Academic work has moved toward wear-and-tear, realism and "AI-environment" fingerprints, and new instruction-semantics fingerprinting work is mostly about ARM or other non-x86 targets.

### Cited Findings
- ATT&CK T1497 sub-techniques: T1497.001 System Checks, T1497.002 User Activity Based Checks, T1497.003 Time Based Checks. Page version 2.0, last modified 11 Sep 2026. — [MITRE T1497](https://attack.mitre.org/techniques/T1497/)
- T1497.003 documents sleep-then-compare-clock checks (e.g. ThiefQuest compares elapsed time against the time it slept). — [MITRE T1497.003](https://attack.mitre.org/techniques/T1497/003/)
- Picus Red Report 2026: T1497 was the #4 most-used technique in 2025, seen in 20% of 221,054 samples (reported via a search summary; the primary report was not fetched). — [search pointer: Unit 42 / Picus coverage](https://unit42.paloaltonetworks.com/sandbox-evasion-memory-detection/?lg=en&pdf=print)
- Unit 42 argues that, for some evasions, nothing short of a custom analysis hypervisor is an effective fix. — [Unit 42](https://unit42.paloaltonetworks.com/sandbox-evasion-memory-detection/?lg=en&pdf=print)
- Foundational work (2017): "Spotless Sandboxes" shows that wear-and-tear artifacts separate real hosts from sandboxes. — [Miramirkhani et al., IEEE S&P 2017](https://www.securitee.org/files/wearntear-oakland2017.pdf)
- 2026: the "AIprint" measurement study (arXiv 2607.14434, Sui et al., submitted 16 Jul 2026) adds AI-software artifacts (assistant config folders, model caches, environment variables) as a new sandbox-evasion surface. It argues that building a convincing AI environment costs far more than the spoofing detection needs, and it cites wear-and-tear detection at 92.86% accuracy. — [arXiv 2607.14434](https://arxiv.org/abs/2607.14434)
- Longitudinal prevalence study of evasive techniques (2021). — [arXiv 2112.11289](https://arxiv.org/pdf/2112.11289)
- A 2025 thesis: modifying sandbox artifacts made 47.8% of 1,700 highly evasive samples run their payloads. — [AAUP thesis](https://repository.aaup.edu/jspui/bitstream/123456789/3610/1/%d9%85%d8%ad%d9%85%d8%af%20%d8%b5%d9%84%d8%a7%d8%ad.pdf)

### Inferences
- For a TCG sandbox, every category applies: system checks (CPUID, firmware, devices), timing (icount) and user activity (none in an automated service launch).

### Gaps
- I found no 2024-2026 top-venue paper aimed specifically at detecting x86 QEMU TCG on Windows. Recent instruction-semantics work targets ARM, LoongArch and other architectures (see the instruction-semantics section).
- I did not fetch the Picus Red Report 2026 primary source.

## CPUID-based checks

### Takeaway
Under default settings, QEMU TCG with qemu64 is identifiable in a few instructions. It sets the hypervisor bit, reports the unique `TCGTCGTCGTCG` signature at leaf 0x40000000, reports the brand string "QEMU Virtual CPU version X", and reports an AMD family 15 / model 107 signature with a feature set (SVM, but no SSSE3/SSE4/AVX/POPCNT) that no real CPU of that age or later has. `TCGTCGTCGTCG` exposes TCG specifically, unlike `KVMKVMKVM`. Mainstream test suites (Check Point list, al-khaser CPUID list) do not list it.

### Cited Findings
- **Leaf 0x40000000 vendor (TCG-specific).** Since QEMU 2.10, TCG returns "TCGTCGTCGTCG" at leaf 0x40000000 (EAX=0x40000001), only when `tcg_enabled() && cpu->expose_tcg`. It can be turned off with `-cpu ...,tcg-cpuid=off`. The patch's rationale: KVM, VMware, Hyper-V, Xen and bhyve all fill this leaf, so TCG was the outlier. — [Berrange patch](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/src/commit/1ce36bfe6424243082d3d7c2330e1a0a4ff72a43); [qemu-devel thread](https://lists.gnu.org/archive/html/qemu-devel/2017-05/msg01016.html); code in [target/i386/cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c) (`case 0x40000000`, `DEFINE_PROP_BOOL("tcg-cpuid", X86CPU, expose_tcg, true)`)
- virt-what detects QEMU through `TCGTCGTCGTCG` (2017). — [virt-tools-list](https://listman.redhat.com/archives/virt-tools-list/2017-July/013986.html)
- eShard (Aug 2025) lists `cpuid eax=0x40000000 -> TCGTCGTCGTCG` as a TCG detection and notes that QEMU fills this leaf even though TCG is not a hypervisor. — [eShard blog](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- Check Point's vendor-string table lists bhyve, Microsoft Hv (Hyper-V/VirtualPC), KVMKVMKVM, prl hyperv, VBoxVBoxVBox, VMwareVMware and XenVMMXenVMM. It does not list TCG. — [Check Point Evasions: CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- al-khaser's CPUID checks cover the hypervisor bit and the vendors KVM, Hyper-V, VMware, Xen, Parallels and VirtualBox. TCG is not listed. — [al-khaser README](https://github.com/ayoubfaouzi/al-khaser)
- **Hypervisor bit (leaf 1 ECX[31]).** QEMU sets `CPUID_EXT_HYPERVISOR` unconditionally in `x86_cpu_load_model` (`env->features[FEAT_1_ECX] |= CPUID_EXT_HYPERVISOR;`, local line 8486). This is generic (any hypervisor) and not TCG-specific. It can be cleared with `-cpu qemu64,-hypervisor`. — [target/i386/cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c); [Check Point CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- **qemu64 profile.** `.name="qemu64", .level=0xd, .vendor=CPUID_VENDOR_AMD ("AuthenticAMD"), .family=15, .model=107, .stepping=1`. Leaf 1 EDX = PPRO_FEATURES (FPU, DE, PSE, TSC, MSR, MCE, CX8, PGE, CMOV, PAT, FXSR, MMX, SSE, SSE2, PAE, SEP, APIC) plus MTRR, CLFLUSH, MCA, PSE36. Leaf 1 ECX = SSE3 | CX16 (plus the hypervisor bit). 0x80000001 EDX = LM | SYSCALL | NX; ECX = LAHF_LM | SVM. `.xlevel=0x8000000A`. `.model_id = "QEMU Virtual CPU version " QEMU_HW_VERSION` (the version is "2.5+" in qemu-xen's hw-version.h). — [target/i386/cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c); [include/qemu/hw-version.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/qemu/hw-version.h)
- TCG itself can emulate AVX and AVX2: `TCG_EXT_FEATURES` includes AVX and F16C, and `TCG_7_0_EBX_FEATURES` includes AVX2. qemu64 does not expose them by default. — [target/i386/cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c)
- 2022 QEMU patch for issue 217: aligned 128-bit SSE accesses now raise #GP on misalignment (MO_ALIGN_16). Before this, TCG silently accepted them. — [lore.kernel.org patch](https://lore.kernel.org/all/20220830034816.57091-1-ricky@rzhou.org/t/)

### Inferences
- A "real AMD K8 (family 0Fh) that has SVM, NX, LM and CX16 but runs Win10 x64 with 2 cores" is plausible on paper. The tells are the brand string, the hypervisor bit, the 0x40000000 leaf, and the model number 107 (0x6B) paired with "QEMU Virtual CPU". A simple heuristic like "AMD family 15 combined with a Windows 10 build" also looks anomalous today.
- Win10 x64 boots without SSE4.1/POPCNT. Windows 11 24H2 requires SSE4.2/POPCNT, so a qemu64 guest could not run it.
- Leaf consistency checks to expect: brand leaves 0x80000002-4 against the family/model; leaf 0xB/0x1F topology against the reported core count; cache leaves (legacy-cache); leaf 0x80000008 address sizes; the SVM bit being advertised while EFER.SVME cannot be enabled from user mode. Detectors such as VMAware compare brand-string databases against the core count. The specific VMAware flags were not verified (see Gaps).
- Mitigations: use `-cpu` with a named real model (e.g. `Skylake-Client` or `EPYC`) and `model-id=`, `tcg-cpuid=off`, `-hypervisor`. But TCG cannot faithfully implement every feature of a modern model, and some flags will be filtered with warnings.

### Gaps
- I could not retrieve VMAware's technique table (its docs page was empty when fetched), so I cannot quote its exact brand-string or `TCGTCGTCGTCG` checks.
- I found no in-the-wild malware report citing the `TCGTCGTCGTCG` string. The search result explicitly found none.

## Timing checks, including what icount mode looks like

### Takeaway
Classic timing probes (RDTSC around CPUID, sleep acceleration, timer-API consistency) target VM-exit cost and sandbox sleep skipping. Under `-icount shift=2,sleep=off`, guest RDTSC is not host time: it equals icount virtual nanoseconds, so every guest instruction advances the TSC by exactly 4. CPUID and the other "VM-exiting" instructions cost the same 4 ticks as a NOP. The result is zero jitter and an "unrealistically cheap CPUID", and the guest's sense of wall-clock speed is set by the instruction count rather than the host. I found no public write-up describing a fingerprint aimed specifically at icount. The points below come from QEMU source.

### Cited Findings
- al-khaser timing checks: RDTSC with CPUID to force a VM exit; an RDTSC variant around heap/handle calls; Sleep/SleepEx/NtDelayExecution; looped small delays; sleep followed by a GetTickCount acceleration check; timers (SetTimer, timeSetEvent, CreateWaitableTimer, CreateTimerQueueTimer); WaitForSingle/MultipleObject(s) down to the Nt variants; IcmpSendEcho delay. Large crypto loops are marked "todo". — [al-khaser README](https://github.com/ayoubfaouzi/al-khaser)
- Emulators take longer because each instruction must be translated before it runs, which is a classic emulator timing signal (2009). — [Kang et al. 2009](https://people.eecs.berkeley.edu/~dawnsong/papers/2009%20emulating%20p11-kang.pdf)
- Raffetseder et al. 2007 give general emulator-detection methods and some aimed specifically at x86 QEMU (foundational). — [isc07](https://www.auto.tuwien.ac.at/~chris/research/doc/isc07_detection.pdf)
- **icount semantics.** Virtual time advances as instructions execute. With `sleep=off`, idle vCPUs never sleep: the virtual clock jumps straight to the next timer deadline, which is meant to give "deterministic execution time, isolated from host latencies". — [softmmu/icount.c](https://qemu.googlesource.com/qemu/+/00a3f9c60ab0e5c8fd7bfbc300323f012cdd2fa6/softmmu/icount.c); [accel/tcg/icount-common.c](https://git.zx2c4.com/qemu/tree/accel/tcg/icount-common.c)
- `icount_to_ns(icount) = icount << icount_time_shift` and `icount_get = qemu_icount_bias + icount_to_ns(icount)`. So shift=2 means 4 ns of virtual time per instruction. — [accel/tcg/icount-common.c](https://gitlab.com/qemu-project/qemu/-/blob/master/accel/tcg/icount-common.c)
- **RDTSC under TCG+icount.** `helper_rdtsc` returns `cpu_get_tsc(env) + env->tsc_offset`. `cpu_get_tsc` returns `cpus_get_elapsed_ticks()`, and when icount is active the TCG accel sets `ops->get_elapsed_ticks = icount_get`. — [target/i386/tcg/misc_helper.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/tcg/misc_helper.c); [hw/i386/x86-cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/i386/x86-cpu.c); [accel/tcg/tcg-accel-ops.c](https://gitlab.com/qemu-project/qemu/-/blob/master/accel/tcg/tcg-accel-ops.c); [system/cpus.c](https://gitlab.com/qemu-project/qemu/-/blob/master/system/cpus.c)
- Known icount problems: `sleep=off` was broken and slow in 2018 (since fixed), and icount can make boots more than 10x slower. — [LP#1790460](https://lore.kernel.org/all/156476830098.29006.4959983778968773829.malone@wampee.canonical.com/T/); [LP#1774677](https://bugs.launchpad.net/bugs/1774677); [LP#1774412](https://bugs.launchpad.net/qemu/+bug/1774412)
- A countermeasure to sleep-acceleration checks, from the "Pepper" work: return a mix of real and virtual time so the sample cannot tell time was skipped. — [MITRE T1497.003](https://attack.mitre.org/techniques/T1497/003/); [arXiv 2112.11289](https://arxiv.org/pdf/2112.11289)
- eShard (2025) TCG check: two threads increment and decrement a shared variable. Because TCG runs translation blocks to completion, the race behaves abnormally consistently. The authors call this check "not very accurate". — [eShard blog](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)

### Inferences (derived from the source above; not externally confirmed)
- **RDTSC delta around CPUID.** On real hardware CPUID costs about 100-200 cycles, and in VMs with exits about 1,000+. Under icount shift=2, `rdtsc; cpuid; rdtsc` gives roughly (instruction count) × 4, about 8-12 ticks. That is far below any threshold, so the classic "CPUID is too slow" check passes, but a "too fast / zero variance" check would fail. Repeated measurements are bit-identical, which real hardware never produces because of interrupts, SMIs and frequency scaling.
- **TSC rate.** The guest TSC runs at 1 tick per virtual ns (1 GHz). Windows calibrates the TSC and QPC against the PIT, HPET and ACPI PM timer, which also run on the virtual clock, so they stay mutually consistent. Cross-checks such as QPC against GetTickCount, or RDTSC against KUSER_SHARED_DATA, will therefore mostly agree. The anomalies are a 1.000 GHz TSC with an "AMD family 15 QEMU" brand, and perfectly uniform per-instruction cost: a divide, a memory load, a cache-missing load, CPUID and RDTSC all cost the same 4 ns.
- **Microarchitectural timing is flattened.** Cache-miss vs cache-hit timing (e.g. CLFLUSH+reload) and branch-misprediction timing show no difference, because icount counts instructions rather than cycles. Any check built on "memory access latency differs after a flush" will report a non-physical CPU.
- **Sleep.** With sleep=off, `Sleep(N)` in an idle system jumps virtual time to the deadline. The guest sees exactly N ms elapse on every clock, so in-guest sleep-skipping checks pass. Real wall-clock time, observable only over the network (absent here) or through a host-backed device, would disagree. RTC: if `-rtc clock=vm/host` and the base are left at host defaults, the CMOS RTC date may come from the host while the TSC is virtual. This needs checking against the user's own det=on build.
- **Slow guest.** Malware that measures how much work fits in a known amount of wall time sees a CPU of about 250 MIPS (1 instruction per 4 ns) regardless of the host. Busy-loop "time bomb" delays (e.g. a 10^9-iteration loop) cost about 4+ s of virtual time, but much more host time.
- **2 vCPUs.** TCG MTTCG is disabled under icount (icount forces single-threaded round-robin). Inter-thread races therefore behave unusually deterministically, which strengthens the eShard race-condition check.

### Gaps
- I found no published paper or blog that fingerprints QEMU icount specifically (constant ticks per instruction, zero-variance RDTSC). This should be treated as an open, unpublished attack surface; the inferences above should be verified empirically in the guest.
- I did not verify whether the local det=on build changes `tsc_offset` or `rtc` behaviour.

## TCG instruction-semantics differences ("red pills")

### Takeaway
Automated red-pill generation against x86 QEMU dates to 2009 (EmuFuzzer: about 20k QEMU red pills). Recent (2024-2026) differential work mainly targets ARM, LoongArch and other architectures, and confirms that QEMU semantic mismatches remain plentiful. For x86 TCG, concrete known divergences include alignment and exception behaviour, operand-width bugs, translation-block atomicity, and gaps in unimplemented features. Some older checks, such as "unaligned SSE doesn't fault", were fixed in 2022.

### Cited Findings
- Foundational: Paleari et al. (WOOT 2009) generated red pills automatically and found 20,728 that detect QEMU. — [WOOT'09 paper](https://static.usenix.org/events/woot09/tech/full_papers/paleari.pdf)
- Foundational: the issta14 work on emulator-detection and the Blackthorne et al. WOOT 2016 work (AV-emulator fingerprinting). — [ISSTA'14](https://www.cs.ucr.edu/~heng/pubs/issta14.pdf); [WOOT'16 Blackthorne](https://usenix.org/system/files/conference/woot16/woot16-paper-blackthorne.pdf)
- EXAMINER-PRO (IEEE TSE 2024, DOI 10.1109/TSE.2024.3406900): 155,642 inconsistent instruction streams between real ARM devices and QEMU, covering 30% of encodings and 47.8% of instructions (ARMv7 only). — [TSE EXAMINER-PRO](https://zxxyy.github.io/assets/pdf/TSE_EXAMINER-PRO.pdf); earlier version [arXiv 2105.14273](https://arxiv.org/pdf/2105.14273v2)
- InstrSem (USENIX Security 2026) infers semantics of undocumented instructions and finds QEMU-vs-Loongson inconsistencies and instructions that crash QEMU. — [USENIX Sec'26](https://www.usenix.org/conference/usenixsecurity26/presentation/hetterich-lorenz-instrsem); [CISPA](https://cispa.de/en/research/publications/104993-instrsem-automatically-and-generically-inferring-semantics-of-undocumented-cpu-instructions)
- Sem86 (VT, QRS'26) argues that all existing emulators hard-code semantics, and builds a data-driven x86 emulator. — [Sem86](https://ssrg.ece.vt.edu/papers/qrs26-sem86.pdf)
- x86 TCG divergences fixed in 2022: misaligned 128-bit SSE did not raise #GP (now MO_ALIGN_16), and `cvttps2pi`/`cvtps2pi` read 16 bytes instead of 8. — [lore patch series](https://lore.kernel.org/all/20220830034816.57091-1-ricky@rzhou.org/t/); [cvtps2pi patch](https://lore.kernel.org/all/CAFoVXjh2RA4MF0m2n0AxAgK=4HA9TRCmKiMNe2+MKbApS14gfg@mail.gmail.com/T/)
- The local tree (v11.1.0-rc0) applies `MO_ALIGN_16`/`MO_ALIGN_32` in `translate.c` for aligned vector loads and stores (local lines 2101-2145). — [target/i386/tcg/translate.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/tcg/translate.c)
- eShard (Aug 2025) lists a misaligned `movntps` check (real hardware raises an access violation; "emulators often execute unaligned accesses without errors"). — [eShard blog](https://www.eshard.com/blog/windows-anti-vm-detection-bypass). **Conflict:** QEMU ≥7.2-era alignment enforcement suggests this no longer fires on current QEMU ([lore](https://lore.kernel.org/all/20220830034816.57091-1-ricky@rzhou.org/t/)). Whether `movntps` in particular takes the aligned path was not verified.
- Check Point lists "exotic instructions" (MMX that emulators don't support), SIDT/SGDT/SLDT red pills, and illegal-opcode checks (mainly VirtualPC). — [Check Point CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- al-khaser includes IDT/LDT/GDT location checks and the STR trick. — [al-khaser](https://github.com/ayoubfaouzi/al-khaser)

### Inferences
- SIDT/SGDT red pills are largely meaningless on Win10 x64 (per-CPU tables at kernel addresses, and UMIP where present). qemu64 does not expose UMIP, so user-mode SIDT succeeds, which is normal for that CPU class.
- Candidate x86 TCG tells to test for: x87 80-bit precision and denormal edge cases (TCG uses softfloat); undefined flags after MUL/IMUL/BSF/BSR/shift-by-0 (TCG may differ from Intel/AMD on "undefined" flags); the 15-byte instruction-length limit and #GP/#UD ordering; prefix-redundancy handling; self-modifying code within the same translation block (TCG handles it through page protection and TB invalidation, so an SMC store to the immediately following instruction may behave differently from a real CPU's pipeline/SMC snoop); no real cache/TLB timing (see Timing); and missing instructions (AVX/SSE4/POPCNT #UD under qemu64 even though modern code assumes them). None of these was confirmed by a 2024-2026 x86-specific source in this pass.

### Gaps
- I found no 2023-2026 x86-QEMU-specific differential-testing paper. The x86 TCG frontend was rewritten (decode-new) in 2023-2024. The new decoder could have introduced or removed divergences, but no source was found.

## Firmware, device, registry and WMI artifacts

### Takeaway
A default SeaBIOS/i440fx/IDE QEMU guest exposes "QEMU" or "Bochs" in almost every hardware string Windows records: SMBIOS (manufacturer "QEMU", product "Standard PC (i440FX + PIIX, 1996)", BIOS vendor SeaBIOS), ACPI OEM ID "BOCHS " with table ID "BXPC", disk "QEMU HARDDISK" with serial QM00001, CD "QEMU DVD-ROM", PCI 1234:1111 VGA, 8086:7010 PIIX3 IDE, and MAC 52:54:00. These identify QEMU (TCG or KVM alike), not TCG specifically. al-khaser has explicit QEMU checks for most of them.

### Cited Findings
- **SMBIOS.** `smbios_set_defaults("QEMU", mc->desc, mc->name)` sets manufacturer "QEMU", product = machine description, version = machine name. For i440fx, `m->desc = "Standard PC (i440FX + PIIX, 1996)"`. Before 2013, SeaBIOS defaults gave "Bochs"/"Bochs". — [hw/i386/fw_cfg.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/i386/fw_cfg.c); [hw/i386/pc_piix.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/i386/pc_piix.c); [commit b29ad07e](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/commit/b29ad07ee8ff44115ac9167bba51d1cf59f8649c)
- SMBIOS entry point default: `auto` for machine types 9.0 and newer, 64-bit for 8.1-8.2, 32-bit for 8.0 and older. `auto` exists partly because Windows did not detect SMBIOS 3.0-only entry points. — [qemu commit bf376f30](https://qemu.googlesource.com/qemu/+/bf376f3020dfd7bcb2c4158b4ffa85c04d44f56d); [2c7c45b3](https://qemu.googlesource.com/qemu/+/2c7c45b3d0ba097ac99bf4b9a13c6de1d7724032)
- **ACPI.** `#define ACPI_BUILD_APPNAME6 "BOCHS "` and `#define ACPI_BUILD_APPNAME8 "BXPC    "`, used as OEM ID and OEM table ID. — [include/hw/acpi/aml-build.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/hw/acpi/aml-build.h)
- **IDE.** Default model "QEMU HARDDISK", CD-ROM "QEMU DVD-ROM", serial `"QM%05d"` (first drive QM00001), firmware revision = QEMU_HW_VERSION. — [hw/ide/core.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/ide/core.c)
- **PCI IDs.** `PCI_VENDOR_ID_QEMU 0x1234`, `PCI_DEVICE_ID_QEMU_VGA 0x1111` (std VGA), `PCI_VENDOR_ID_REDHAT_QUMRANET 0x1af4` (virtio), `PCI_VENDOR_ID_REDHAT 0x1b36`, PIIX3 IDE `0x7010` (vendor 8086). — [include/hw/pci/pci.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/hw/pci/pci.h); [include/hw/pci/pci_ids.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/hw/pci/pci_ids.h)
- **MAC.** Default base 52:54:00:12:34:xx. — [net/net.c](https://gitlab.com/qemu-project/qemu/-/blob/master/net/net.c)
- **al-khaser QEMU checks (verbatim).** `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0` Identifier contains "QEMU"; `HKLM\HARDWARE\Description\System` SystemBiosVersion contains "QEMU"; existence of `SYSTEM\CurrentControlSet\Enum\PCI\VEN_1B36*`; processes `qemu-ga.exe`, `vdagent.exe`, `vdservice.exe`; directories `qemu-ga`, `SPICE Guest Tools`; SMBIOS strings "qemu"/"QEMU"; ACPI strings `FWCF`, `QEMU0002`, `BOCHS`, `BXPC`; ACPI FACP ("PCAF") byte at offset 45 == 0. — [al-khaser Qemu.cpp](https://raw.githubusercontent.com/ayoubfaouzi/al-khaser/master/al-khaser/AntiVM/Qemu.cpp)
- al-khaser also checks disk strings through SetupAPI (QEMU, VMware, VBOX, VIRTUAL HD), the SMBIOS table count, power-policy checks, generic WMI queries, MAC prefixes (VBox/VMware/Parallels/Xen/Hybrid Analysis, but none for QEMU), and `NtQueryLicenseValue`. — [al-khaser README](https://github.com/ayoubfaouzi/al-khaser)
- Check Point firmware checks: raw firmware table through `NtQuerySystemInformation` class 76 with provider 'FIRM' (scanning 0xC0000), and raw SMBIOS through 'RSMB'. The listed strings cover VMware, VirtualBox, Parallels and VirtualPC only. — [Check Point Firmware tables](https://evasions.checkpoint.com/src/Evasions/techniques/firmware-tables.html)
- **WMI thermal and fan.** GravityRAT (2018) queries `MSAcpi_ThermalZoneTemperature`, which VMs usually lack. `Win32_Fan` presence is a 2024-2025 check, defeated by adding an SMBIOS type 27 cooling device (shown on Xen, Jun 2025). Check Point has a WMI page. — [Fortuna/GravityRAT](https://andreafortuna.org/2018/05/21/malware-vm-detection-techniques-evolving-an-analysis-of-gravityrat/); [wbenny 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html); [Check Point WMI](https://evasions.checkpoint.com/src/Evasions/techniques/wmi.html); [MS Win32_Fan](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-fan)
- A Sigma rule flags PowerShell that combines `Get-WmiObject` with `MSAcpi_ThermalZoneTemperature`/`Win32_ComputerSystem`. — [detection.fyi Sigma](https://detection.fyi/sigmahq/sigma/windows/powershell/powershell_script/posh_ps_detect_vm_env)

### Inferences
- Expected values in this guest: Win32_ComputerSystem Manufacturer=QEMU, Model="Standard PC (i440FX + PIIX, 1996)"; Win32_BIOS Manufacturer/SMBIOSBIOSVersion contain SeaBIOS/rel-1.x (and `SystemBiosVersion` holds "BOCHS - 1" in the registry); Win32_DiskDrive Model "QEMU HARDDISK ATA Device"; Win32_CDROMDrive "QEMU QEMU DVD-ROM ATA Device"; Enum\IDE keys `DiskQEMU_HARDDISK___...` and `CdRomQEMU_DVD-ROM...`; display adapter "Microsoft Basic Display Adapter" on VEN_1234&DEV_1111; no Win32_Fan, no thermal zone; probably no Win32_PhysicalMemory SMBIOS type 17 serials or part numbers. These are inferences from QEMU defaults. The exact Windows-side strings (e.g. the "BOCHS - 1" SystemBiosVersion format) should be confirmed by dumping the guest.
- All of these identify QEMU or Bochs regardless of accelerator. Most can be overridden with `-smbios type=0/1/2/3/4/17`, `-device ide-hd,model=,serial=,ver=`, `-acpitable`, or patched ACPI_BUILD_APPNAME and SeaBIOS strings. The ACPI OEM ID and PCI 1234:1111 need source patches or a different VGA.
- In this setup "no network" removes MAC/OUI checks, but the lack of a NIC (or of internet connectivity) is itself a sandbox heuristic.

### Gaps
- No primary source was found listing exact SeaBIOS SMBIOS type 0 strings (BIOS vendor/version/date) for the bundled SeaBIOS version. They should be dumped from the guest.

## Hardware profile and environment (wear-and-tear, user activity)

### Takeaway
Generic sandbox heuristics apply in full. 2 vCPUs, 4 GB RAM, a small disk, low uptime, a fresh profile, no user input and a non-standard launch path (`C:\Panda\sample.exe` started by a service) are classic tells. The parent-process and path checks are especially relevant to this setup.

### Cited Findings
- al-khaser includes GEN_SANDBOX checks plus anti-debug "parent process is Explorer.exe" and loaded-DLL checks (Sandboxie, Wine, VirtualPC and other hooking DLLs). — [al-khaser README](https://github.com/ayoubfaouzi/al-khaser)
- Check Point process checks include sandbox DLLs such as `sbiedll.dll`. — [Check Point Processes](https://evasions.checkpoint.com/src/Evasions/techniques/processes.html)
- Wear-and-tear artifacts (browser history, event-log volume, registry size, DNS cache, and so on) separate sandboxes from real hosts. — [Spotless Sandboxes, S&P 2017](https://www.securitee.org/files/wearntear-oakland2017.pdf)
- User-activity checks are ATT&CK T1497.002. Recent malware uses mouse-movement "geometry" to prove a human is present. — [MITRE T1497](https://attack.mitre.org/techniques/T1497/); [BleepingComputer](https://www.bleepingcomputer.com/news/security/the-new-turing-test-how-threats-use-geometry-to-prove-humanness/amp/)
- AI-tooling presence is now a realism signal (2026). — [arXiv 2607.14434](https://arxiv.org/abs/2607.14434)

### Inferences
- Likely triggers here: a parent process other than explorer.exe (a custom service runs under services.exe, possibly as SYSTEM in session 0, so there is no interactive desktop or foreground window); a folder name containing "Panda"; the file name "sample.exe" (common in sandbox name lists); SYSTEM as the user; uptime in minutes; a disk under 60-80 GB (unknown here); 2 cores (many checks require at least 2, some at least 4); 4 GB RAM (borderline; checks often want at least 4 GB); no recent documents, no installed browsers, a low process count.
- Running as SYSTEM in session 0 also changes GUI-related checks: GetCursorPos fails or the cursor never moves, and GetForegroundWindow returns NULL.

### Gaps
- I did not retrieve sources giving current numeric thresholds (cores, RAM, disk) used by 2024-2026 families.

## Anti-debug overlap that fires under emulation

### Takeaway
The standard anti-debug checks (PEB flags, NtQueryInformationProcess, INT 2D, trap flag, INT3) should not fire in a clean TCG guest with no debugger attached. They become relevant if the instrumentation (e.g. PANDA plugins, gdbstub) changes single-step or exception delivery, or if TB-granular execution changes when the trap flag is observed.

### Cited Findings
- al-khaser's anti-debug set: IsDebuggerPresent, CheckRemoteDebuggerPresent, PEB BeingDebugged/NtGlobalFlag/heap flags, NtQueryInformationProcess (ProcessDebugPort/Flags/Object), NtQueryObject, invalid-handle close, UnhandledExceptionFilter, OutputDebugString, debug registers, INT3, PAGE_GUARD, INT 0x2D, INT 1, trap flag, parent = explorer.exe, SeDebugPrivilege on csrss, NtSetInformationThread hide, NtYieldExecution, TLS callbacks, jobs, write-watch, hook detection. — [al-khaser README](https://github.com/ayoubfaouzi/al-khaser)
- Check Point lists STI and illegal-opcode exception tricks with expected exception codes (0xC0000096, 0xC000001D/1E, 0xC0000005), mostly aimed at VirtualPC. — [Check Point CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)

### Inferences
- Under TCG, `pushf; or TF; popf; <insn>` single-step and `int 2d` are emulated in helpers. Bugs in exception priority (e.g. TF combined with a faulting instruction, or the MOV SS/POP SS interrupt shadow with TF) are classic red-pill candidates, but no 2024-2026 x86 TCG-specific confirmation was found.
- A "parent not explorer.exe" check overlaps with the custom-service launch.

### Gaps
- No source found on TCG-specific single-step or exception-ordering bugs in current QEMU.

## Public test suites and coverage

### Takeaway
al-khaser is the only classic suite with explicit, current QEMU checks (registry, SMBIOS, ACPI, disk, guest-agent processes). None of the classic suites lists `TCGTCGTCGTCG`. pafish (archived Aug 2025) and InviZzzible (last push 2022) are dormant. VMAware (about 90 techniques, actively maintained, can name QEMU as a brand) is the modern reference. Of these, only eShard's 2025 blog has TCG-specific (rather than QEMU-generic) checks.

### Cited Findings
- al-khaser: v0.81, 554 commits, `--check QEMU` among VBOX/VMWARE/VPC/KVM/XEN/WINE/PARALLELS/HYPERV/GEN_SANDBOX. — [al-khaser](https://github.com/ayoubfaouzi/al-khaser)
- pafish: archived by its owner on 22 Aug 2025 (read-only). The latest version is not visible on the repo page. — [pafish](https://github.com/a0rtega/pafish)
- InviZzzible (Check Point; VB2016 and ShmooCon 2017): JSON-configured checks covering VMware, VirtualBox, Hyper-V, QEMU, Xen, Sandboxie and Wine; last pushed 2022-04-05. The VMAware README calls pafish and InviZzzible abandoned. — [ecosyste.ms InviZzzible](https://awesome.ecosyste.ms/projects/github.com%2FCheckPointSW%2FInviZzzible); [VMAware README](https://raw.githubusercontent.com/NotRequiem/VMAware/main/README.md)
- Check Point's firmware-table examples come from VMDE, and InviZzzible implements all of them. — [Check Point Firmware tables](https://evasions.checkpoint.com/src/Evasions/techniques/firmware-tables.html)
- VMAware: "around 90 unique VM detection techniques", CI-monitored, ports actively maintained; QEMU is in its brand table. — [VMAware README](https://raw.githubusercontent.com/kernelwernel/VMAware/main/README.md)
- eShard (Aug 2025): TCG-specific checks (`TCGTCGTCGTCG`, a TB race condition, misaligned `movntps`). — [eShard](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)

### Inferences
- A practical approach for this environment is to run al-khaser (`--check QEMU --check GEN_SANDBOX`, plus the timing checks) and VMAware inside the guest under the real service launcher, and record which checks fire.

### Gaps
- I could not retrieve VMAware's technique flag table (the docs page rendered empty) or pafish's source check list. Their exact QEMU and TCG coverage remains unverified.
- The Unprotect Project category page returned 404 (`unprotect.it/category/sandbox-evasion/`), so it is not cited.
