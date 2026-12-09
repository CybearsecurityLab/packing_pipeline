# Unmasking evasion on a deterministic QEMU tracer

Our certified backend fails the cheapest checks malware runs. Out of the box it identifies itself as QEMU, and in places as TCG specifically, in almost every channel a check reads:

- **CPUID:** hypervisor bit set, `TCGTCGTCGTCG` at leaf 0x40000000, brand "QEMU Virtual CPU", AMD family 15 / model 107.
- **Firmware:** SMBIOS "QEMU" / "Standard PC (i440FX + PIIX, 1996)", ACPI "BOCHS"/"BXPC".
- **Devices:** disk "QEMU HARDDISK" with serial QM00001, "QEMU DVD-ROM", PCI 1234:1111.
- **How the sample starts:** a LocalSystem service in session 0 starts `C:\Panda\sample.exe` inside a job object, and no mouse ever moves.

The exotic threat is not the main one. Instruction-semantics "red pills" exist, and icount produces timing that is perfectly uniform and looks non-physical. But the protectors and stealers documented in 2023–2026 mostly use **CPUID bit 31 and the vendor leaf, raw SMBIOS/firmware tables, registry/WMI hardware strings, Sleep/GetTickCount timing, window and process counts, and mouse movement**. Their usual reaction is to exit, show a message and stop, or stall waiting for a human. Very few use TCG-specific tricks.

Most of these artifacts can be removed with static, deterministic configuration: `-cpu` properties, `-smbios`, ACPI OEM properties, IDE `model=`/`serial=`, and guest-image changes. Every such change alters the guest-visible backend, so it needs a **new boot snapshot and re-certification as a separate profile**, and its results must never be pooled with the certified labels.

Our local failures fit this picture, though the evidence is indirect:

- **The `-cpu qemu64,-hypervisor` test.** It had little chance of changing anything. It leaves the TCG vendor leaf exposed. It was applied to a snapshot that Windows booted under plain qemu64. And it was run on benign packers that mostly have no VM checks.
- **The Nehalem failure.** This most likely came from resuming a qemu64-booted Windows snapshot under a different CPU vendor and feature set. It is probably not a TCG limitation.
- **Themida and VMProtect.** Their outcomes cannot be called "VM detected" until the tracer records what the code checked and how it exited. That is the job of the `evasion_suspected` detector designed below. It is observational, adds no virtual time under icount, and can be partly prototyped offline on existing certified traces with no re-certification.

## Four layers betray the backend, and only two are TCG-specific

The detection field still follows MITRE's three sub-techniques: system checks, user-activity checks and time-based checks ([MITRE T1497](https://attack.mitre.org/techniques/T1497/)). Picus's Red Report 2026 ranks virtualization/sandbox evasion as **the #4 technique of 2025, seen in 20% of 221,054 samples**. That figure reached us through secondary coverage rather than the primary report ([Unit 42](https://unit42.paloaltonetworks.com/sandbox-evasion-memory-detection/?lg=en&pdf=print)).

For our backend, these checks fall into four layers of increasing specificity:

1. **Generic sandbox realism**: hardware size, user activity, wear-and-tear, and how the sample is launched.
2. **QEMU-generic identity strings**: the same under KVM or TCG.
3. **TCG-specific CPUID artifacts.**
4. **icount/TCG behavioural tells**: timing and instruction semantics.

The table marks what fires on our default configuration. "Fires" means the artifact is present and readable. It does not mean any given sample checks for it.

| Layer | Concrete check | Value on our backend | Specificity |
|---|---|---|---|
| CPUID | Leaf 1 ECX[31] hypervisor bit | Set: QEMU ORs it in unconditionally in `x86_cpu_load_model` ([cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c)) | Generic VM |
| CPUID | Leaf 0x40000000 vendor | `TCGTCGTCGTCG` while `tcg-cpuid` stays at its default of on ([Berrange patch](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/src/commit/1ce36bfe6424243082d3d7c2330e1a0a4ff72a43)) | **TCG-specific** |
| CPUID | Brand / family / features | "QEMU Virtual CPU version 2.5+", AuthenticAMD family 15 model 107, SVM but no SSSE3/SSE4/AVX/POPCNT ([cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c)) | QEMU (qemu64 model) |
| Firmware | SMBIOS type 0/1 | Manufacturer "QEMU", product "Standard PC (i440FX + PIIX, 1996)", SeaBIOS ([fw_cfg.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/i386/fw_cfg.c), [pc_piix.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/i386/pc_piix.c)) | QEMU-generic |
| Firmware | ACPI OEM ID / table ID | "BOCHS " / "BXPC" ([aml-build.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/hw/acpi/aml-build.h)) | QEMU-generic |
| Devices | IDE model/serial, PCI IDs | "QEMU HARDDISK" QM00001, "QEMU DVD-ROM", VGA 1234:1111, PIIX3 8086:7010 ([ide/core.c](https://gitlab.com/qemu-project/qemu/-/blob/master/hw/ide/core.c), [pci_ids.h](https://gitlab.com/qemu-project/qemu/-/blob/master/include/hw/pci/pci_ids.h)) | QEMU-generic |
| WMI | `Win32_Fan`, `MSAcpi_ThermalZoneTemperature` | No instances ([wbenny 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html), [zhaodice](https://github.com/zhaodice/qemu-anti-detection)) | Generic VM |
| Timing | RDTSC around CPUID "too slow" | Passes. TSC = icount virtual ns, so CPUID costs about 4 ns like a NOP ([misc_helper.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/tcg/misc_helper.c), [icount-common.c](https://gitlab.com/qemu-project/qemu/-/blob/master/accel/tcg/icount-common.c)) | Inverse tell: **icount-specific** zero jitter |
| Timing | Sleep vs GetTickCount drift | **Fires locally**: hxor's `Sleep(500)` measured 578–734 ms against a 550 ms gate at shift=2 (`.superpower/ATTEMPTS.md`) | **icount-specific** (about 250 MIPS virtual CPU) |
| Semantics | Thread race, misaligned SSE | The race outcome is deterministic, because icount forces single-threaded round-robin. Misaligned SSE is partly fixed upstream ([eShard](https://www.eshard.com/blog/windows-anti-vm-detection-bypass), [lore](https://lore.kernel.org/all/20220830034816.57091-1-ricky@rzhou.org/t/)) | **TCG-specific** |
| Launch | Parent, session, path, job, service | `guest_launcher.exe` as LocalSystem in session 0, sample inside a job object, folder `C:\Panda`, service "PANDA packed-sample pilot" (`ops/panda/guest_launcher.c`, `ops/panda/panda_pilot_live.reg`) | Ours alone |
| Activity | Mouse, windows, wear-and-tear | No input. Minimal window count. Fresh image ([Spotless Sandboxes](https://www.securitee.org/files/wearntear-oakland2017.pdf)) | Generic sandbox |

### The CPUID and firmware layers fail first and cheaply

QEMU's `qemu64` model is a fingerprint in its own right. It reports AMD family 15 model 107 with SVM, NX and LM, but no SSSE3, SSE4, POPCNT or AVX. TCG itself can emulate AVX and AVX2, but this model does not expose them ([cpu.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/cpu.c)). The `TCGTCGTCGTCG` leaf deserves particular attention. **Mainstream catalogs (Check Point's vendor table, al-khaser's CPUID list) do not list it, and no in-the-wild malware report citing it was found** ([Check Point CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html), [al-khaser](https://github.com/ayoubfaouzi/al-khaser)). The danger is that a check written as "leaf 0x40000000 returns any non-empty vendor" catches us anyway. That is the logic VMProtect uses for its hypervisor-vendor check ([cyber.wtf 2023](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)).

The firmware and device layer is where al-khaser has explicit QEMU rules. It matches "QEMU" in the SCSI port Identifier and in `SystemBiosVersion`, ACPI strings `BOCHS`/`BXPC`/`FWCF`/`QEMU0002`, `VEN_1B36` PCI keys, and the processes `qemu-ga.exe` and `vdagent.exe` ([al-khaser Qemu.cpp](https://raw.githubusercontent.com/ayoubfaouzi/al-khaser/master/al-khaser/AntiVM/Qemu.cpp)). Malware also reads raw SMBIOS and ACPI through `NtQuerySystemInformation` with the 'RSMB' and 'FIRM' providers ([Check Point firmware tables](https://evasions.checkpoint.com/src/Evasions/techniques/firmware-tables.html)). That bypasses any registry cosmetics, so the strings have to change at the source.

### icount creates a timing fingerprint nobody has published yet

Under `-icount shift=2`, guest RDTSC returns `icount_get`: each retired instruction advances virtual time by exactly 4 ns ([tcg-accel-ops.c](https://gitlab.com/qemu-project/qemu/-/blob/master/accel/tcg/tcg-accel-ops.c), [icount-common.c](https://gitlab.com/qemu-project/qemu/-/blob/master/accel/tcg/icount-common.c)). This is a double-edged property. The classic "CPUID causes a slow VM exit" sandwich passes easily. QEMU's own documentation says icount "does not attempt to emulate how long an instruction would take on real hardware" ([QEMU icount docs](https://www.qemu.org/docs/master/devel/tcg-icount.html)). The consequences follow from the source rather than from any published attack:

- repeated measurements are bit-identical;
- a divide, a cache-missing load, CPUID and RDTSC all cost the same;
- CLFLUSH+reload timing shows no difference between a cache hit and a miss.

**No published fingerprint aimed specifically at icount was found**, so this surface is open but unexploited as far as the public record shows.

The one icount tell we have measured is mundane and real. A `GetTickCount(); Sleep(500); GetTickCount()` check with a 550 ms threshold failed every time at shift=2, with deltas of 578, 672 and 734 ms. It passed only at shift=0 with sleep=off (515 ms). This is a 250-MIPS virtual CPU paying for scheduler and wake-up work in virtual time, not instrumentation overhead (`.superpower/ATTEMPTS.md`). Any sample using Sleep-drift gates with tight margins will see us as "slow".

### Instruction semantics matter mostly through exception fidelity

Automated red-pill generation once found **20,728 QEMU-detecting instruction sequences** ([Paleari et al., WOOT 2009](https://static.usenix.org/events/woot09/tech/full_papers/paleari.pdf)). Recent differential testing still finds tens of thousands of QEMU mismatches, but on ARM and LoongArch: EXAMINER-PRO found 155,642 inconsistent ARMv7 streams ([TSE 2024](https://zxxyy.github.io/assets/pdf/TSE_EXAMINER-PRO.pdf)), and InstrSem targets undocumented Loongson instructions ([USENIX Sec 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/hetterich-lorenz-instrsem)).

For x86 TCG, the best-documented current tells come from eShard (2025) and the 2019 work they rest on ([Jang et al.](https://daehee87.github.io/data/qemu.pdf)):

- a two-thread race whose outcome is abnormally stable because translation blocks run to completion. eShard rate it "not very accurate", but it gets stronger under icount's single-threaded round-robin;
- misaligned `movntps`.

The `movntps` claim conflicts with upstream: since 2022 QEMU raises #GP on misaligned aligned-SSE accesses ([lore patch](https://lore.kernel.org/all/20220830034816.57091-1-ricky@rzhou.org/t/)), and the local v11.1 tree applies `MO_ALIGN_16`/`MO_ALIGN_32` ([translate.c](https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/tcg/translate.c)). Whether `movntps` takes that path was not verified.

The semantic area that matters more in practice is **exception delivery**. GuLoader's control flow runs through a vectored exception handler. It used breakpoints in 2022, added single-step and access-violation exceptions in 2023, and added `ILLEGAL_INSTRUCTION` and `PRIVILEGED_INSTRUCTION` exceptions in 2024–25 ([Zscaler 2026](https://www.zscaler.com/blogs/security-research/technical-analysis-guloader-obfuscation-techniques)). Any divergence between TCG and silicon in exception type, ordering or reported context turns into a crash that looks exactly like "no unpacking".

## Protectors gate on CPUID and firmware; stealers gate on humans

### Commercial protectors: opt-in VM checks with visible reactions

**Themida/WinLicense** ships with "Allow execution under VMWare/Virtual PC" **enabled by default**, so blocking VMs is an explicit author choice. Anti-debugger, anti-sandbox and file/registry-monitor detection are on by default ([Oreans help](https://oreans.com/help/tm/hm_protection-options.htm), [Themida 3.0.7 configs](https://chosen-instruction-attack.github.io/docs/prologue/obfuscator_configuration)). When VM blocking is on, the documented reaction is a message box, "Sorry, this application cannot run under a Virtual Machine", followed by exit ([WineHQ 48789](https://www.winehq.org/pipermail/wine-bugs/2020-March/530977.html)). Under Wine a Themida demo simply crashed on start instead ([WineHQ 49121](https://list.winehq.org/archives/list/wine-bugs@list.winehq.org/thread/O53SSI476OZHPML74AXNQ2HIQM57D3FA)). No 2023–2026 write-up lists Themida 3.x's concrete checks. The only hint is a community tool, VmwareHardenedLoader, which claims to beat it by patching SMBIOS/ACPI tables ([VmwareHardenedLoader](https://raw.githubusercontent.com/hzqst/VmwareHardenedLoader/master/README.md)).

**VMProtect 3.6+** is the best documented. Its "Virtualization Tools" option reads several signals ([cyber.wtf 2023](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)):

- the CPUID hypervisor bit and the vendor leaf;
- a trap-flag trick that forces a VM exit with RDTSC or CPUID and inspects the reported EIP;
- raw `FIRM` and `RSMB` firmware tables (BIOS vendor, system UUID, VBox OEM fields);
- BIOS option-ROM ranges;
- `sbiedll.dll`.

It reaches the kernel through its own syscall tables keyed by Windows build. On detection it shows a customisable message and stops ([VMProtect manual](https://vmpsoft.com/support/user-manual/working-with-vmprotect)). Packing is a separate option from virtualisation ([VMProtect overview](https://vmpsoft.com/vmprotect/overview)), so **a VMProtect binary may legitimately never write and then execute anything**.

**Enigma Protector** offers "Checkup of Virtualization Tools". It terminates, optionally with a message, and exposes an API so authors can choose their own reaction. The list of VMs it covers exists only as an image in the manual ([Enigma manual](https://enigmaprotector.com/en/help/manual/programoverview-checkup-virtualizationtools)). Its Hyper-V check fires when Hyper-V is merely enabled ([Enigma forum](https://enigmaprotector.com/forum/viewtopic.php?p=35210)). **No citable source exists for Obsidium's anti-VM behaviour.**

### Malware families: mostly cheap checks, mostly exits

| Family | Documented checks | Reaction | Hits our backend? |
|---|---|---|---|
| GuLoader | NtQueryVirtualMemory scan for DJB2-hashed VM strings, VM driver names, CPUID bit 31 + RDTSC, EnumWindows < 12, MSI products, services, QEMU strings and guest agent ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/guloader-dissection-reveals-new-anti-analysis-techniques-and-code-injection-redundancy/), [SonicWall](https://www.sonicwall.com/blog/guloader-demystified-unraveling-its-vectored-exception-handler-approach), [MITRE](https://attack.mitre.org/techniques/T1497/001/)) | TerminateProcess, or a deliberate crash by zeroing the exception context | Yes: bit 31, window count, exception fidelity |
| SmokeLoader | IDE/SCSI Enum keys containing "qemu"/"virtio", processes `qemu-ga.exe`/`qga.exe` ([n1ght-w0lf](https://n1ght-w0lf.github.io/malware%20analysis/smokeloader), [VMRay](https://www.vmray.com/malware-analysis-spotlight-smoke-loader/)) | Exit | **Yes**: `DiskQEMU_HARDDISK` Enum key |
| Lumma (v4.0+) | Five cursor samples 50 ms apart, angle test ([BleepingComputer](https://www.bleepingcomputer.com/news/security/lumma-stealer-malware-now-uses-trigonometry-to-evade-detection/amp/)) | **Stalls** until it sees human-like movement | Yes: no input ever |
| XWorm 3.x | WMI Win32_ComputerSystem vs "vmware"/"VirtualBox"/"VIRTUAL", SbieDll, disk size, sleep ([Tablog](https://tablog.pages.dev/en/posts/007-decoding-xworm-antidebug), [Group-IB](https://detonation.group-ib.com/report/70121517-6ba7-452d-a9de-16fe112f922f)) | Exit at the first failed check | String list misses "Standard PC", but disk size and sleep can trip |
| StealC | CPU count, VM routines in V2, CIS locale, expiry date, C2 registration ([Acronis](https://www.acronis.com/en/tru/threat-catalog/malware/infostealers/stealc/), [Microsoft 2026](https://microsoft.com/en-us/security/blog/2026/06/24/stealc-and-amadey-breaking-down-infostealers-and-the-cybercrime-services-that-deliver-them)) | Terminates when C2 registration fails | **Yes**: no network |
| DarkTortilla, RogueRobin, UBoatRAT | QEMU/Bochs in WMI BIOS version and similar ([MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)) | Not documented | Yes: SeaBIOS/Bochs strings |

The pattern is consistent. **Explicitly QEMU-aware Windows families key on strings, devices and the guest agent, not on TCG semantics.** No 2023–2026 report was found of Windows malware targeting translation-block timing or instruction-level divergences. Reactions split three ways:

- **Exit**: SmokeLoader, XWorm, GuLoader, Remcos chains, VMProtect, Enigma.
- **Stall**: Lumma's mouse gate and evasive sleep loops.
- **Partial behaviour**: Amadey skips credential theft on CIS keyboard layouts.

Prevalence studies put the scale in context. Pepper found **32.0% of 2016 malware and 40.4% of 2020 malware evasive** by its filtered definition, against **8.4% of goodware** ([Maffia et al.](https://arxiv.org/pdf/2112.11289)). A 2025 thesis reports that modifying sandbox artifacts made **47.8% of 1,700 highly evasive samples** run their payloads ([AAUP thesis](https://repository.aaup.edu/jspui/bitstream/123456789/3610/1/%d9%85%d8%ad%d9%85%d8%af%20%d8%b5%d9%84%d8%a7%d8%ad.pdf)).

### What our local observations do and do not show

Several of the points below are inferences from the sources and our own setup, and each comes with a test that can confirm or refute it.

**Themida, idle variant.** Themida's documented VM reaction is a message box. Our launcher starts the sample as LocalSystem in session 0 (`ops/panda/panda_pilot_live.reg`). A plain `MessageBox` there renders on a desktop nobody can see and blocks forever. So a Themida sample that "goes idle" is **exactly what VM blocking would look like on this backend**. The test is whether the trace shows `NtUserCreateWindowEx`, `NtRaiseHardError` or a `user32!MessageBox*` entry just before the idle tail.

**Themida, crash variant.** An unrecovered exception after about 7,900 basic blocks is a different case. Oreans documents no crash reaction for VM detection. That early in execution, SecureEngine is still in its loader's anti-debug and exception-driven code. Exception fidelity is the more likely culprit, alongside a deliberate crash (GuLoader's technique). The deciding evidence is the exception code, the faulting PC and the instruction bytes. Re-running the same binary on KVM or bare metal would separate "TCG diverges" from "Themida reacts".

**VMProtect.** A sample that runs 1B instructions without write-then-execute does not match VMProtect's documented "message and stop" reaction, which would exit or block idle. Two explanations are more likely. The binary may be virtualised but never packed. Or most of the instruction budget went to VMProtect's own interpreter loops and other guest processes rather than to an unpack. Per-process instruction attribution, plus a check for `CPUID 0x40000000` and an `NtQuerySystemInformation(0x4C, 'RSMB')` call from the sample, would settle it.

**The `-hypervisor` test.** It changing nothing on benign packers is the expected result, for three reasons:

- Those packers mostly lack VM checks; Themida even allows VMs by default.
- Bonzini noted in the original thread that the hypervisor bit and the `TCGTCGTCGTCG` leaf are **separate controls** ([lore thread](https://lore.kernel.org/all/20170505114621.GG12773@redhat.com/t/)). `-hypervisor` alone leaves the TCG signature exposed. The `--transparent` comment in `ops/qemu/run_trace.py` claims it hides the vendor leaf and brand string, and an in-guest CPUID dump should check that claim.
- `build_boot_snapshot.sh` hard-codes `-cpu qemu64`, so the guest kernel booted with the hypervisor bit set and chose its code paths accordingly.

**The Nehalem failure.** This follows from the same fact. `--transparent` with Nehalem resumes a Windows that booted on an AuthenticAMD qemu64 CPU, and switches it under its feet to a GenuineIntel CPU with different CPUID leaves and features. That is an unsupported live CPU swap, and it says nothing about whether TCG can boot Windows on Nehalem from cold.

## Static artifacts hide deterministically; timing and semantics do not

### Configuration and source patches are deterministic by construction

The maintained hardened-QEMU projects, zhaodice/qemu-anti-detection (patches up to 11.1.3) and CAPEv2's `kvm-qemu.sh` (QEMU 9.2.2), mostly replace identifier strings. They change IDE/ATAPI models to names like "SAMSUNG MZ76E120", ACPI "BOCHS"/"BXPC" to "ALASKA"/"AMPC", SeaBIOS vendor and date strings, and the Red Hat PCI vendor ID. Both assume KVM, and **neither touches timing or TCG semantics**. zhaodice says outright that it is "not a silver bullet" for RDTSC ([zhaodice](https://github.com/zhaodice/qemu-anti-detection), [CAPEv2 kvm-qemu.sh](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/kvm-qemu.sh)).

Much of this needs no patch at all:

- `-smbios` covers types 0/1/2/3/4/11/17 and raw `file=` entries ([QEMU invocation](https://www.qemu.org/docs/master/system/invocation.html));
- SMBIOS types 27 and 28 supplied by file populate `Win32_Fan` ([wbenny 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html));
- `-machine x-oem-id=,x-oem-table-id=` replaces the ACPI OEM strings ([commit 602b4582](https://qemu.googlesource.com/qemu/+/602b458201ffd6f261fb8ee16b5175d733d3ec32));
- the det build's qemu64 object exposes `hypervisor=`, `tcg-cpuid=`, `model-id=`, `vendor=` and `tsc-frequency=`, and `ide-hd`/`ide-cd` accept `model=`, `serial=` and `ver=` (local `-device …,help` checks recorded in the countermeasures notes).

All of these are compile-time or launch-time constants with no host-time input, so **they cannot introduce nondeterminism**. What they do is change the guest's code path once. That means a new boot snapshot, a new trace baseline and a new certified identity.

### CPU-model changes are the one static knob with real breakage risk

Named CPU models under TCG produce "TCG doesn't support requested feature" warnings for features such as x2apic, tsc-deadline and AVX ([qemu-devel 2023](https://lists.libreplanet.org/archive/html/qemu-devel/2023-06/msg03313.html)). Each advertised APIC or timer feature can push Windows onto a different timer source, which changes when interrupts fire under icount.

The lowest-risk transparency setting keeps qemu64's feature set and AMD vendor and changes only the identity fields: `hypervisor=off`, `tcg-cpuid=off`, and a `model-id` consistent with an AMD family 15 part. Pairing an Intel brand string with an AMD family-15 signature would itself be a tell. The specific family/model consistency is our inference and should be checked against an in-guest CPUID dump.

This reasoning goes against the repo's current `--transparent` design, which pairs a realistic Intel model with `-hypervisor`.

### Timing transparency is unsolved, but icount gives a rare advantage

No public project fixes timing. icount does provide one property hook-based sandboxes lack. Because **every guest clock (TSC, QPC, PIT/HPET, KUSER_SHARED_DATA) derives from the same instruction-driven virtual clock**, sleep-skipping cross-checks such as GetTickCount against QPC stay mutually consistent. Joe Sandbox has to patch around exactly these checks ([Joe Security](https://www.joesecurity.org/blog/5949477938680764107)).

The remaining tells are absolute speed and uniformity: 250 MIPS, and an identical cost for every instruction class. Three deterministic remedies exist, none of them implemented anywhere public:

- **A lower shift.** The hxor gate passed at shift=0, but shift=2 is what ended the boot lottery (project memory).
- **Seeded, icount-keyed TSC jitter** in the det build.
- **A per-instruction-class virtual cost table**, for example CPUID ≈ 100–200 virtual cycles.

The options to rule out are just as clear. `align`, `-rtc clock=host` and host-tied `tsc-frequency` reintroduce host time. `-rtc base=` should be a fixed, plausible date rather than `localtime`. That makes snapshot rebuilds reproducible and also defeats file-age checks.

### Semantic tells are inherent; the detector matters more than the fix

Translation-block atomicity cannot be removed without abandoning icount's exact-boundary model. Finer or seeded vCPU interleaving is deterministic but costly. Alignment fixes to specific SSE helpers would be deterministic, but should wait until a guest probe shows the tell still exists in v11.1. Transparent-analysis research escaped emulator tells by moving off the emulator: Ether onto hardware virtualisation ([Ether](https://ether.gtisc.gatech.edu/ether_ccs_2008.pdf)), BareCloud onto bare metal ([BareCloud](https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-kirat.pdf)), LO-PHI onto physical taps ([LO-PHI](https://www.ndss-symposium.org/wp-content/uploads/2017/09/lo-phi-low-observable-physical-host-instrumentation-malware-analysis.pdf)). The closest prior art to our setup is V2E: record under virtualisation, replay in an emulator ([ACM survey](https://dl.acm.org/doi/pdf/10.1145/3150376.3150378)). That is not feasible here, because upstream record/replay is TCG-only.

What transfers is **BareCloud/MalGene-style differential execution**. Our determinism turns it from a statistical exercise into an exact one: flip one knob, replay, and any divergence is caused by that knob. MalGene used this kind of alignment to extract signatures grouping into 78 evasion techniques from 2,810 samples ([MalGene](https://sites.cs.ucsb.edu/%7Evigna/publications/2015_CCS_MalGene.pdf)).

The plugin itself is transparent in a way Ether was not. Under icount, plugin cost adds host time but no guest-visible virtual time ([QEMU icount docs](https://www.qemu.org/docs/master/devel/tcg-icount.html)).

## An evasion_suspected flag built from checks, data flow and exits

### Instrument only the instructions and calls that matter

The detector should follow Pepper's two false-positive principles. First, a check counts only if it comes from **red-area code**: the sample's image, its executable allocations, injected code or non-system DLLs. Windows APIs such as `GetMemoryErrorHandlingCapabilities` execute CPUID internally for legitimate reasons. Second, for structure-returning APIs, only reads of the evasion-relevant field count ([Maffia et al.](https://arxiv.org/pdf/2112.11289)).

The FP numbers make the case for these filters. Raw `CPUID` leaf 1 appears in **over 50% of samples in every dataset**. GetTickCount, the hypervisor-bit test, GetCursorPos and NumberOfProcessors left behaviour unchanged in **92±1%** of samples when mitigated. RDTSC changed behaviour in only 6% of samples, and anti-debug checks left it unchanged in only 4% ([Maffia et al.](https://arxiv.org/pdf/2112.11289)).

The detector's inputs come from five mechanisms, all using the QEMU plugin API's translation, exec, memory, discontinuity and register-read callbacks ([QEMU TCG plugins](https://www.qemu.org/docs/master/devel/tcg-plugins.html)).

**1. Translation-time opcode filter.** A scan in `tb_trans_cb` attaches exec callbacks only to these opcodes, keeping the rest of the guest uninstrumented. That restraint is the lesson of the kernel-PC scan slowdown:

- `CPUID` 0F A2, `RDTSC`/`RDTSCP`
- `SIDT`/`SGDT`/`SLDT`/`STR`/`SMSW`
- `IN` with port 0x5658
- `VMCALL`/`VMMCALL`
- `INT 2D`, `ICEBP`, `UD2`, `0F 3F`

**2. Syscall decoding without hooks.** Match `0F 05` at CPL3 and read RAX and the arguments. Map service numbers by parsing ntdll's `Nt*` stubs at boot, which is build-proof; the per-build tables are a fallback ([j00ru](https://j00ru.vexillium.org/syscalls/nt/64/)). A return address outside ntdll or win32u flags a direct syscall, as VMProtect uses ([VUT 2026](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)). The services to decode are:

- `NtQuerySystemInformation`: firmware-table provider 'RSMB', 'ACPI' or 'FIRM'; basic and process information;
- registry opens and queries against the CAPE anti-VM key list ([CAPE signatures](https://github.com/CAPESandbox/community/tree/master/modules/signatures/windows));
- `NtDelayExecution` sums, with CAPE's 250 s and 35 min thresholds ([antisandbox_sleep.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antisandbox_sleep.py));
- the win32k calls `NtUserGetCursorPos` and `NtUserBuildHwndList`;
- `NtTerminateProcess` exit status.

**3. Export-entry exec callbacks** for APIs that never reach a syscall: `GetTickCount` (KUSER_SHARED_DATA), `GetSystemFirmwareTable`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExW`, `EnumWindows`. The caller is attributed from `[RSP]`.

**4. Aho–Corasick over red-area memory writes** for decrypted artifact strings and WQL class names: "QEMU", "BOCHS", "BXPC", "TCGTCGTCGTCG", "VBox", "Win32_BIOS", "MSAcpi_ThermalZoneTemperature". WMI executes in WmiPrvSE.exe, so the sample's own syscalls will not show it.

**5. Bounded data-flow follow-up.** For up to about 30 instructions after a CPUID or RDTSC pair, look for a `bt`/`test`/`and`/`shr` on bit 31, a compare against a vendor-string immediate, or a subtraction feeding `cmp`+`Jcc`. Record the branch direction actually taken.

### Tiers turn noisy signals into a defensible flag

| Tier | Signals (red-area only) | Rule |
|---|---|---|
| High | CPUID 0x40000000–0x400000FF with a vendor compare; IN 0x5658 / 'VMXh'; user-mode SIDT/SGDT/SLDT/STR/SMSW; illegal-opcode probe resumed by a red-area handler; firmware-table read + string compare; VM-vendor registry key; WQL for BIOS/thermal/fan | Flags alone |
| Medium | RDTSC pair ≤50 insns feeding CMP+Jcc ([Pepper](https://arxiv.org/pdf/2112.11289)); SystemBiosVersion / ProcessorNameString / Enum\IDE reads ([CAPE antivm_generic_bios](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antivm_generic_bios.py)); cumulative sleep ≥250 s; tool names in process or window enumeration | Flags with an outcome anomaly, or with ≥2 other signals |
| Low | Leaf-1 bit-31 test; GetTickCount; cursor polling; CPU/RAM/disk size reads | Flags only with ≥3 distinct checks in a short window plus an outcome anomaly |

Outcome anomalies are what turn a check into evidence of evasion. CAPE's 2026 evasive-exit work measures the gap between the triggering check and the last API call ([VUT 2026](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)). Pepper calls a sample "active" at ≥50 native API calls ([Maffia et al.](https://arxiv.org/pdf/2112.11289)). Bayer et al. found 12.45% of samples terminating without sufficient activity (cited in the same paper).

Our tracer can compute five outcome signals from events it already emits:

- the instruction count from the last check to process exit;
- whether any file write, registry write or child process followed the check;
- the exit status;
- an unhandled-exception exit, meaning a discontinuity into `KiUserExceptionDispatcher` followed by termination with 0xC0000xxx;
- an idle tail of wait or delay calls, flagged most strongly when a window or hard-error call precedes it in session 0. That last case is the Themida signature hypothesised above.

Each hit writes an evidence record:

```
{signal_id, tier, pid, tid, module+rva, red_area, icount, inputs, outputs, branch_pc, branch_taken, insns_to_exit}
```

The `inputs` and `outputs` fields hold the raw values: leaf, port, registry path or firmware provider going in; registers or strings coming back. The flag is `evasion_suspected` plus this list.

Calibration uses determinism. Re-run a flagged sample under a profile that flips the implicated knob and diff the block traces. A divergence upgrades the flag to `evasion_confirmed`, with the knob recorded as evidence. No divergence is a measured false positive. Pepper's 8.4% goodware rate is the ceiling to beat, and project practice requires measuring that spread on a goodware set before trusting the tiers.

Packaging decides the certification cost. The detector changes the plugin binary, and the plugin hash is part of the backend identity (`ops/qemu/run_trace.py`), so the in-plugin version needs re-certification. It should therefore ship in the same re-certification as other plugin work. The outcome tier, and any signal derivable from existing per-block and file-I/O events, can be built first as an **offline analyser over already-certified traces with zero identity change**.

## Twelve changes ranked by yield per unit of certification risk

The ranking puts first what tells us *whether* evasion is happening, because those changes cost nothing in certification. It then bundles every guest-visible change into **one hardened profile** with its own snapshot, re-certification and label pool. The certified qemu64 profile stays the labelling backend. The hardened profile serves as a confirmation channel until a decision is made to re-label the whole corpus under it.

| # | Change | Layer | Expected impact | Determinism risk | Certification risk |
|---|---|---|---|---|---|
| 1 | Run al-khaser (`--check QEMU --check GEN_SANDBOX` plus timing) and a custom probe as ordinary samples. The probe dumps CPUID leaves 0/1/0x40000000/0x80000002–4, RDTSC deltas, misaligned `movntps`, the thread race, and Sleep(500) drift | Test only | Ground truth on which tells fire; checks the `--transparent` comment | None | **None**: certified backend unchanged |
| 2 | Offline outcome analyser over existing traces: exit-after-check distance, exception codes, idle tails, window and hard-error calls before an idle tail, per-process instruction attribution | Post-processing | Settles the Themida idle/crash and VMProtect cases | None | None |
| 3 | Make the `--transparent` profile build its own boot snapshot with the identical `-cpu` string, and add `tcg-cpuid=off` | Harness | Removes the live CPU-swap breakage; makes the hardened profile testable at all | None | None for certified; the new profile needs its own certification |
| 4 | `-cpu qemu64,hypervisor=off,tcg-cpuid=off,model-id=<AMD K8-consistent brand>`, keeping vendor and features | QEMU CLI | Defeats VMProtect, GuLoader and generic bit-31/vendor-leaf gates | Low: static, though the Windows timer path may change | New snapshot + re-certification |
| 5 | `-smbios type=0,1,2,3,4,17` with OEM-like values; `-smbios file=` types 27/28 (fan); `-machine x-oem-id=,x-oem-table-id=`; `-rtc base=<fixed date>,clock=vm` | QEMU CLI | Defeats RSMB/ACPI scans, WMI manufacturer/BIOS/fan checks, RogueRobin-style BIOS checks, file-age checks | None (constants) | New snapshot + re-certification |
| 6 | Replace `-drive …,if=ide` with `if=none` + `-device ide-hd,model=,serial=,ver=` and `ide-cd`, at the same bus positions | QEMU CLI | Defeats SmokeLoader Enum\IDE, al-khaser SCSI Identifier, SetupAPI disk-string checks | Low; must keep blkdet and bus order | New snapshot + re-certification |
| 7 | Launch as an interactive user in session 1 with explorer.exe as parent; drop "Panda" from path and service name; rename `sample.exe`; reconsider the job object | Guest + launcher | Defeats parent/path/name checks; makes message-box reactions observable rather than silent hangs | Low if the launch stays guest-scheduled | Launcher hash change → re-certification |
| 8 | Guest realism: sparse ≥100 GB disk, ≥12 top-level windows, installed apps, browser profile, documents, aged event logs, no QEMU/SPICE agents | Guest image | Defeats GuLoader's window count, disk-size gates, wear-and-tear checks | None (baked into the image) | New base image + snapshot |
| 9 | Deterministic human input from a guest-side helper that moves the cursor along non-linear paths on a virtual-time schedule. Not host QMP injection, which is host-timed | Guest image | Unblocks Lumma-style stalls and GetLastInputInfo checks | Medium: must stay guest-driven | Re-certification |
| 10 | Ship the in-plugin `evasion_suspected` detector (opcode filter, syscall decoding, export hooks, string scan, tiers) | Plugin | Per-sample evidence; makes every other row measurable | None: observational, no virtual time | Plugin hash → re-certification; bundle with #4–#9 |
| 11 | Det-build source patches: ACPI APPNAME, SeaBIOS strings/dates (CAPE list), VGA 1234:1111 (or `-vga none` if Windows tolerates it), fw_cfg names | QEMU source | Closes residual QEMU/Bochs strings in raw firmware | None (compile-time constants) | QEMU hash → full re-certification |
| 12 | Timing research: icount-keyed seeded TSC jitter, a per-class virtual cost table, a lower shift for the hardened profile only | QEMU source | Addresses Sleep-drift gates like hxor's and zero-variance tells; no public precedent | Medium–high: affects interrupt timing and the boot lottery | Full re-certification; experimental |

Rows 1–3 should come before any further knob-flipping. Rows 4–10 form a single hardened-profile release. Rows 11–12 come only if the detector shows residual QEMU-string or timing evasions after that release.

Two uncertainties carry the most weight:

- **Whether Windows 10 is stable under TCG with `hypervisor=off`.** No source tested it. A cold boot under the new profile is the first experiment.
- **Whether the high tier's FP rate is acceptable on goodware.** No published rate exists for hypervisor-leaf or firmware-table queries from user code.

## Conclusion

Our certified backend is less a sophisticated emulator that malware must work to unmask than an easily read one that our own launch method makes harder to diagnose. The TCG-specific surfaces are real: the `TCGTCGTCGTCG` leaf, zero-jitter icount timing and translation-block-atomic races. But the documented 2024–2026 ecosystem barely uses them, while the strings, devices, session-0 service launch and absent human input trip mainstream checks directly. The most important practical finding cuts the other way too. A service-launched sample that shows a "cannot run under a VM" dialog hangs silently, so on our backend detection can look identical to idleness or slowness. That is why measurement has to come before hardening.

Determinism turns out to be an asset for anti-evasion work rather than a constraint. It makes single-knob differential replay exact, it keeps every guest clock mutually consistent, and it lets an observational detector run without perturbing guest time. The binding constraint is certification. Every guest-visible fix creates a new backend identity. The sound strategy is to keep the certified qemu64 profile as the labelling backend, build one hardened profile with its own snapshot and certification, and treat disagreement between the two as the definition of evasion.
