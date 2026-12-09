# Countermeasures: making QEMU TCG (and other) analysis environments transparent to VM/emulator/sandbox detection, and whether they fit deterministic icount tracing

Scope note: about 20 web lookups. Primary sources are GitHub repos, QEMU source, docs and mailing lists, vendor blogs, and papers. I also checked the project's own det QEMU build (`/data/determinism/qemu-det-build/qemu-system-x86_64`, version string "11.0.90 (v11.1.0-rc0-dirty)") with `-device qemu64-x86_64-cpu,help`, `-machine pc,help` and `-device ide-hd,help`. Those local checks are marked "local check" below and have no URL. The repo currently launches with `-icount shift=2,sleep=...`, `-rtc base=localtime,clock=vm` (ops/qemu/build_boot_snapshot.sh:80) and `-icount det=on` (ops/qemu/run_trace.py:475).

## 1. Hardened QEMU projects: what each one patches

### Takeaway
The two maintained patch sets are zhaodice/qemu-anti-detection and CAPEv2's installer/kvm-qemu.sh. Both mostly change identifier strings: device model names, ACPI OEM IDs, SeaBIOS vendor and date strings, PCI vendor IDs, and the KVM CPUID signature. Both assume KVM, and neither touches timing or TCG instruction semantics. String patches are deterministic, so they are safe for a det TCG build. The KVM-specific parts do nothing under TCG.

### Cited Findings
- zhaodice/qemu-anti-detection describes itself as a patch for several QEMU versions. It renames emulator-identifying devices (for example "QEMU keyboard" becomes "ASUS keyboard"), changes serial numbers, changes "the VM bit in the guest's UEFI", and changes the Boot Graphics Record Table. — [zhaodice/qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection)
- Supported QEMU versions: 6.2, 7.0, 7.2, 8.0, 8.1, 8.2, 10.2 and 11.1. The newest patches are `qemu-10.2.2.patch` and `qemu-11.1.3.patch`, which also disable KVM's `KVM_X86_QUIRK_FIX_HYPERCALL_INSN` quirk. The project is still maintained into the 11.x era. — [zhaodice/qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection)
- Its README admits these limits:
  - it is "not a silver bullet", and timing checks (RDTSC) are not addressed;
  - WMI classes such as `Win32_Fan` and `CIM_Sensor` return "No instance(s) available";
  - VirtIO is mostly unusable because entries are renamed;
  - the example config is a KVM libvirt domain.

  — [zhaodice/qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection); patch failures on newer QEMU (9.0.2) were reported on the [Proxmox fork](https://github.com/zhaodice/proxmox-ve-anti-detection) and [linuxcontainers forum](https://discuss.linuxcontainers.org/t/qemu-anti-detection-patch-ubuntu-24-04-3/24762)
- CAPEv2 `installer/kvm-qemu.sh` targets QEMU 9.2.2 (`qemu_version=9.2.2`) and builds with `--enable-kvm`. — [CAPEv2 kvm-qemu.sh](https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/kvm-qemu.sh)
  - QEMU-side sed replacements:
    - `QEMU HARDDISK` becomes `SAMSUNG MZ76E120` (hw/ide/core.c, hw/scsi/scsi-disk.c);
    - `QEMU DVD-ROM` and `QEMU CD-ROM` become `HL-PQ-SV WB8`;
    - `QEMU MICRODRIVE`, the ATAPI/SCSI vendor `"QEMU"` and `QEMU PenPartner tablet` are also replaced;
    - `KVMKVMKVM\0\0\0` becomes `GenuineIntel` (target/i386/kvm/kvm.c);
    - `"BOCHS "` becomes `ALASKA`, and `BXPC` is replaced, in include/hw/acpi/aml-build.h;
    - `Bochs Pseudo` in iPXE is replaced;
    - `PCI_VENDOR_ID_REDHAT` 0x1b36 becomes 0x8086.
  - SeaBIOS-side replacements:
    - `Bochs`/`BOCHS`/`BOCHSCPU` in config.h;
    - `QEMU/Bochs` in vgasrc/Kconfig;
    - BIOS date strings (06/23/99, 04/01/2014, 01/01/2011) are moved to 2018;
    - `SeaBIOS` becomes `AMIBios`;
    - `BXPC` in the DSDT/SSDT tables becomes `A M I` / `AMPC`.
  - It does not handle fw_cfg. A `cpuid` brand variable is defined but no sed command uses it. Many replacements default to `<WOOT>` placeholders that the user has to fill in via kvm-config.sh.
- The DeepWiki summary of CAPE installation agrees that kvm-qemu.sh "patches identifiable strings in QEMU and SeaBIOS". It is a secondary, auto-generated source. — [DeepWiki CAPEv2 install](https://deepwiki.com/kevoreilly/CAPEv2/2-installation-and-setup)
- Other hidden-VM recipes cover the same ground for KVM/libvirt: hiding the KVM signature, hv-vendor-id, and SMBIOS passthrough. — [r0ttenbeef hidden VM guide](https://r0ttenbeef.github.io/Deploy-Hidden-Virtual-Machine-For-VMProtections-Evasion-And-Dynamic-Analysis), [furtest hidden_vm](https://furtest.fr/posts/hidden_vm), [batusan/Hardened-qemu](https://raw.githubusercontent.com/batusan/Hardened-qemu/master/README.md)
- The VMware and VirtualBox equivalents work at guest or VM-config level:
  - VMwareCloak (PowerShell) edits VM-indicative registry keys, kills VMware processes and renames or deletes VMware drivers and files. It explicitly does not handle RDTSC or CPUID checks. — [VMwareCloak](https://github.com/hartl3y94/vmwarecloak)
  - antivmdetection generates VirtualBox templates plus a guest batch file, and must be run before the OS is installed. — [antivmdetection](https://www.github.com/GaetanoLanciato/antivmdetection)

### Inferences
- Under TCG, the KVM-specific parts (KVMKVMKVM signature, hypercall quirk) are irrelevant. The TCG equivalent is the `TCGTCGTCGTCG` leaf 0x40000000 signature, which a command-line property can turn off (see section 2).
- The string and ID replacements (IDE/ATAPI model, ACPI OEM, SeaBIOS strings, PCI vendor) are compile-time constants. They add no host-time input, so they should not affect determinism.
- Rebuilding SeaBIOS changes the firmware bytes. It changes the deterministic boot trace once, but does not make it nondeterministic. Existing boot snapshots and any certified trace baselines would have to be regenerated after such a change.
- Changing the PCI vendor ID to 0x8086 for Red Hat devices can break guest driver matching, as with the VirtIO breakage zhaodice reports. With IDE plus i440fx and no virtio, the Red Hat PCI IDs in use are probably few. This should be checked with `lspci` inside the guest.

### Gaps
- I found no hardened-QEMU project that targets TCG specifically, or that addresses TCG instruction-semantics tells.
- I did not read the zhaodice patch diff line by line. Whether it touches fw_cfg, EDID or the "QEMU" USB strings was not confirmed.
- I found no current (2024-2026) CAPE documentation page on hardening. Only the script itself was checked.

## 2. Command-line-only countermeasures, and CPU model choice under TCG

### Takeaway
Many artifacts can be removed without patches:
- CPUID hypervisor bit and TCG signature: `hypervisor=off`, `tcg-cpuid=off`;
- brand and vendor strings: `model-id=`, `vendor=`;
- SMBIOS types 0/1/2/3/4/11/17, plus arbitrary types via `file=`;
- ACPI OEM IDs: `-machine x-oem-id=,x-oem-table-id=`;
- IDE disk and CD strings: `ide-hd`/`ide-cd` `model=`, `serial=`, `ver=`;
- extra ACPI tables: `-acpitable`.

All of these are static configuration, so they are compatible with deterministic icount tracing. The open risk is changing the CPU model away from qemu64.

### Cited Findings
- `-smbios` syntax supports:
  - type=0 vendor/version/date/release;
  - type=1 manufacturer/product/version/serial/uuid/sku/family;
  - type=2 baseboard;
  - type=3 chassis;
  - type=4 sock_pfx/manufacturer/version/serial/asset/part/processor-family/processor-id;
  - type=11 OEM strings;
  - type=17 memory loc_pfx/bank/manufacturer/serial/asset/part/speed;
  - `file=binary` for raw entries.

  On x86 all SMBIOS tables together are limited to 65535 bytes. — [QEMU invocation docs](https://www.qemu.org/docs/master/system/invocation.html)
- `-acpitable [sig=][,rev=][,oem_id=][,oem_table_id=][,oem_rev=][,asl_compiler_id=][,asl_compiler_rev=][,data=|file=]` adds ACPI tables. A supplied SLIC table's oem_id and oem_table_id override those fields in the RSDT and FADT. — [QEMU invocation docs](https://www.qemu.org/docs/master/system/invocation.html)
- QEMU's ACPI headers default to OEM ID "BOCHS " and OEM table ID "BXPCxxxx". A 2020-21 patch series made them overridable as machine properties (OEM ID up to 6 bytes, table ID up to 8 bytes), and they were later renamed `x-oem-id` / `x-oem-table-id`. — [qemu commit 602b4582](https://qemu.googlesource.com/qemu/+/602b458201ffd6f261fb8ee16b5175d733d3ec32), [rename commit](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/commit/90a66f48471975fd46f1caab1574679f0a0ef74b), [patch thread](https://lore.kernel.org/all/20210119003216.17637-3-posteuca@mutex.one/T/)
  - Local check: the det build's `-machine pc,help` lists `x-oem-id` and `x-oem-table-id`.
- Since 2017, TCG reports `TCGTCGTCGTCG` in CPUID leaf 0x40000000. The `tcg-cpuid=off` CPU property suppresses it. Paolo Bonzini noted that the hypervisor feature bit (CPUID.1:ECX[31]) is a separate control. — [Berrange patch thread](https://lore.kernel.org/all/20170505114621.GG12773@redhat.com/t/), [commit 1ce36bfe](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/commit/1ce36bfe6424243082d3d7c2330e1a0a4ff72a43)
  - Local check: the det build's qemu64 CPU object exposes `hypervisor=<bool>`, `tcg-cpuid=<bool>` (default on), `model-id=<string>`, `vendor=<string>`, `tsc-frequency=<int>`, `hv-vendor-id`, and `kvm=<bool>`.
- Malware commonly checks:
  - CPUID.1:ECX bit 31;
  - the leaf 0x40000000 vendor string, which is `TCGTCGTCGTCG` for QEMU TCG;
  - SIDT/"Red Pill" IDT base;
  - `GetPwrCapabilities` ThermalControl == FALSE;
  - disk size thresholds (for example under 20 GB total or 10 GB free).

  — [eShard, Aug 2025](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- SMBIOS type 27 (cooling device) and type 28 (temperature probe) structures supplied with `-smbios file=` populate WMI `Win32_Fan`, without patching QEMU. Windows' cimwin32.dll reads them, and a type 28 probe referenced by the fan's handle is needed. — [wbenny, Jun 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html)
- Named CPU models under TCG can trigger "TCG doesn't support requested feature" warnings, because TCG does not emulate every CPUID feature. Reported examples include `x2apic`, `tsc-deadline`, `avx` and `lm` with `-cpu Nehalem` on qemu-i386. Some warnings (ht, cmp-legacy with 2+ vCPUs, OSPKE) were QEMU bugs that were later fixed. TCG features are not checked against the host CPU. — [qemu-devel 2023-06](https://lists.libreplanet.org/archive/html/qemu-devel/2023-06/msg03313.html), [oniro issue](https://gitlab.eclipse.org/eclipse/oniro-core/oniro/-/issues/794), [commit 5979f50f](https://qemu.googlesource.com/qemu/+/5979f50fa9fdbb3fb49e2b498f84faa7503c8ed1), [commit bb4928c7](https://qemu.googlesource.com/qemu/+/bb4928c7cafe50ab2137a0034e350ef1bfa044d9), [libvirt qemu64 thread](https://lists.libvirt.org/archives/list/devel@lists.libvirt.org/thread/3LFO5MXJ6Y52KSB3JCVZ45BW23YOOQDM/)
- QEMU's CPU-model documentation lists the named x86 models and their feature flags. — [qemu-cpu-models(7)](https://man.archlinux.org/man/qemu-cpu-models.7.en.txt)

### Inferences
- The cheapest high-value set, without changing the CPU model, is `-cpu qemu64,hypervisor=off,tcg-cpuid=off,model-id="Intel(R) Core(TM) i5-..."`.
  - Caveat: Windows 10 changes behaviour when the hypervisor bit is set (enlightenments, timer-source choice). Turning it off changes the guest's code path, and therefore the trace baseline. Expect to re-certify determinism after the change, not a loss of determinism.
- A model-id brand string is cosmetic, but family/model/stepping stay qemu64's (AMD-like family 15 defaults, with vendor "AuthenticAMD" in upstream qemu64 unless overridden). A real-looking Intel brand paired with that family/model mismatch is itself a tell.
  - Setting `vendor=GenuineIntel` plus a coherent `family=`/`model=`/`stepping=` without changing the feature set is lower risk than switching to Nehalem.
  - This is my inference from QEMU's CPU property model. Verify with CPUID dumps in the guest.
- Why Nehalem or other realistic models can break a TCG guest (inference, no direct source found): the named model advertises features that TCG either does not implement (the warnings above) or implements differently, such as x2apic, tsc-deadline and perf-related leaves. Windows then picks code paths (for example the TSC-deadline timer or x2APIC mode) that are less tested under TCG or interact with icount timer behaviour. For determinism, any change to the set of APIC/timer features changes when guest interrupts fire.
- `ide-hd,model=,serial=,ver=` and `ide-cd,model=,serial=,ver=` exist in the det build (local check). They replace the "QEMU HARDDISK" / "QEMU DVD-ROM" strings that CAPE patches in source. Deterministic.
- `x-oem-id` / `x-oem-table-id` plus SeaBIOS string patches cover ACPI. The SeaBIOS-built tables (SMBIOS date and vendor in type 0) can be overridden with `-smbios type=0,vendor=,version=,date=` instead of rebuilding SeaBIOS.
- i440fx vs q35: no source found in this pass. i440fx (PIIX, 1996-era chipset) is itself a detectable artifact. Moving to q35 changes the whole device tree (AHCI instead of IDE, ICH9) and would need new snapshots and re-certification.

### Gaps
- I found no authoritative list of which named x86 models TCG "fully" supports.
- I found no source on whether Windows 10 under TCG is reliable with `hypervisor=off`. Expected to work, but untested in the sources.
- I did not read the `-icount` and `-rtc` sections of the invocation page, which was truncated.

## 3. Timing transparency (RDTSC, sleep acceleration) and how icount helps or hurts

### Takeaway
No hardened-QEMU project solves timing. icount is a double-edged tool:
- It makes guest time a pure function of retired instructions, which is deterministic and immune to host load.
- But the fixed ns-per-instruction rate means every instruction costs the same virtual time. That tell is consistent but unrealistic: CPUID, RDTSC, page faults and I/O cost no more than a NOP.

`shift=2` (4 ns/insn, about 250 MIPS) is a plausible but slow CPU. Making the clock look realistic per instruction class would need deterministic cost tables inside QEMU. I found no maintained implementation of that.

### Cited Findings
- icount stores a count of executed instructions in the timer subsystem, and virtual time is derived from it. "QEMU does not attempt to emulate how long an instruction would take on real hardware". The mapping can use "a fixed number of ns per instruction" or be adjusted to track wall-clock (align). It "is an essential part of the record/replay support" and "is incompatible with multi-threaded TCG". — [QEMU TCG icount devel docs](https://www.qemu.org/docs/master/devel/tcg-icount.html)
- The zhaodice patch explicitly does not address RDTSC timing. — [zhaodice/qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection)
- Timing checks bracket operations with RDTSC, often adding CPUID to force a VM exit. al-khaser catalogs RDTSC+CPUID and Locky-style RDTSC around GetProcessHeap/CloseHandle. — [al-khaser](https://github.com/ayoubfaouzi/al-khaser)
- A 2026 YARA-rule study found the RDTSC/RDTSCP timing rule was the only one to produce more false positives than true positives, because it overlaps with benign performance code. — [MDPI 2026 YARA anti-VM library](https://www.mdpi.com/2624-800X/6/2/69)
- Malware cross-checks clocks (QueryPerformanceCounter vs GetTickCount) to detect sandboxes that skip sleeps. Joe Security describes "adaptive detonation" that patches out RDTSC gates and advances the clock past file-age checks. — [Joe Security blog](https://www.joesecurity.org/blog/5949477938680764107)
- Rossow et al. (DIMVA 2016) detected hardware-assisted virtualization via timing, noted a serializing-fence variant, and reported that a vendor patched its sandbox against the timing detection. — [Detecting Hardware-Assisted Virtualization](https://www.christian-rossow.de/publications/detectvt-dimva2016.pdf)
- AVLeak (WOOT 2016) fingerprinted AV emulators across six categories including timing. RDTSCP aborted analysis in some emulators. — [AVLeak](https://files.usenix.org/s3fs-public/cdn/woot16-paper-blackthorne_update.pdf)
- An RDTSC-usage study built a Cuckoo extension ("BluePill") that its authors say was as stealthy as commercial sandboxes against evasive samples. — [How Does Malware Use RDTSC?](https://www.researchgate.net/publication/333674989_How_Does_Malware_Use_RDTSC_A_Study_on_Operations_Executed_by_Malware_with_CPU_Cycle_Measurement)
- NDSS 2021 studied how malware behaviour evolves with sandbox run time, using PANDA record then replay. — [Does Every Second Count?](https://www.ndss-symposium.org/wp-content/uploads/ndss2021_4C-5_24475_paper.pdf)

### Inferences
- With `-icount shift=2,sleep=off`, a guest RDTSC delta is a deterministic function of instruction count. Under TCG, i386 `cpu_get_tsc` derives from the virtual clock, which in icount mode is instruction-derived (my reading of QEMU; not confirmed by the fetched docs).
  - Consequence 1: classic "RDTSC around CPUID > threshold" checks probably pass. CPUID costs one instruction's worth of virtual time and has no VM-exit cost.
  - Consequence 2: "RDTSC delta too small or too regular" checks could fire. Two RDTSCs with no work between them return exactly 4 ns × k every time, with zero jitter.
  - Deterministic jitter could be added, for example a seeded PRNG keyed on the icount value added to TSC reads in the det build. This keeps replay determinism. I found no project that does it.
- `sleep=off` makes guest sleeps finish instantly in host time, while guest-visible time still advances correctly. Sleep-skipping cross-checks (GetTickCount vs QPC vs RDTSC) stay mutually consistent because all are derived from the same virtual clock. That is a real advantage over sandboxes that patch individual APIs.
- `align`, `-rtc clock=host` and `tsc-frequency` tied to host time would all reintroduce host-time nondeterminism. They should be avoided. `-rtc base=<fixed date>,clock=vm` is the deterministic option.
  - The repo currently uses `base=localtime`, which changes the starting wall date per run unless snapshot resume fixes it.
  - A fixed, plausible base date also defeats file-age and "system installed recently" checks reproducibly.
- `tsc-frequency=` is a guest-visible CPUID value (leaf 0x15/0x16 on Intel models) that could be set to a realistic value deterministically. Whether TCG honours it for the RDTSC rate under icount is unverified.

### Gaps
- I found no 2022-2026 paper or patch that implements per-instruction-class virtual cycle costs in QEMU TCG for anti-evasion.
- I found no source on time-dilation "TSC hiding" in the Ether style for emulators specifically. Ether's hypervisor approach is covered in section 6.
- `-icount` documentation (shift, align, sleep semantics) was not fetched from the invocation page.

## 4. Instruction-semantics transparency (TCG tells, emulator-faithfulness testing)

### Takeaway
Known TCG semantic tells are not fixed by any public patch set:
- translation-block atomicity, meaning no interrupts land mid-TB;
- unaligned SSE (`movntps`) not faulting;
- historically, FPU/transcendental quirks.

Academic emulator-faithfulness testing exists (EmuFuzzer/PokeEMU, and for ARM, InsDet 2021), but there is little 2022-2026 x86 TCG work. These tells are inherent to the emulator design, and eShard (2025) notes they are hard to patch.

### Cited Findings
- TCG translation blocks run to completion without servicing external interrupts. A two-thread race on a shared counter therefore gives an always-consistent result under TCG, unlike on real hardware. eShard calls this "not very accurate" as a detector. — [eShard, Aug 2025](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- An unaligned `movntps` raises #GP on real hardware but is executed silently by emulators. eShard says it "relies on a limitation inherent to QEMU, making it more difficult to address with patches". The only countermeasure offered is guest-side binary patching of the check. — [eShard, Aug 2025](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- Both techniques come from Jang et al., "Rethinking anti-emulation techniques for large-scale software deployment" (Computers & Security 83, 2019; older, foundational). It concludes that misaligned vector instructions (SSE/NEON) are the most promising anti-emulation technique. — [KAIST repository](https://koasas.kaist.ac.kr/handle/10203/262254), [author PDF](https://daehee87.github.io/data/qemu.pdf), [dblp](https://dblp.org/rec/journals/compsec/JangJLPKKK19.html)
- A KAIST thesis proposes detection of emulated environments based on TCG characteristics and QEMU behavioural discrepancies, with fewer privileges than timing methods. — [KOASAS thesis](https://koasas.kaist.ac.kr/handle/10203/243491)
- InsDet (2021) differentially tested ARM instruction streams on real devices vs QEMU. A rootkit sample showed no malicious behaviour under PANDA (QEMU-based) because QEMU executes streams that real CPUs treat as SIGILL. — [arXiv 2105.14273](https://arxiv.org/pdf/2105.14273)
- Oracle-less automated testing of QEMU TCG frontends (c2t/QDT, 2019/2020) exists for checking frontend correctness. — [Springer PCS 2020](https://link.springer.com/article/10.1134/S0361768820080058)
- Older (pre-2010) anti-emulation work documented QEMU-specific instruction quirks used by malware. — [Kang et al., "Emulating Emulation-Resistant Malware"](https://bitblaze.cs.berkeley.edu/papers/VMSec02-kang.pdf)

### Inferences
- The unaligned-SSE tell could in principle be fixed in the det build: add an alignment check to TCG's i386 `movntps`/`movaps`/`movdqa` helpers. Upstream QEMU already enforces alignment for some SSE ops in recent versions, but this was not verified here and should be tested with a guest probe.
  - Any such fix is deterministic. It changes guest-visible semantics toward hardware, so it is safe for determinism but changes trace baselines.
- TB atomicity cannot be fixed without giving up icount's exact-instruction-boundary model. With 2 vCPUs under single-threaded round-robin TCG, vCPU interleaving is deterministic but coarse (per TB, or per icount slice), so race-based detectors see unrealistically stable outcomes.
  - Making interleaving finer, or pseudo-random with a seed, is a deterministic option, but costs performance.
- FPU/x87 precision and flag-semantics tells: no recent source found. TCG uses softfloat for x87, which is generally faithful for 80-bit, but this was not verified.

### Gaps
- I found no x86-TCG-specific differential-testing paper from 2022-2026.
- I could not fetch EmuFuzzer or PokeEMU details in this pass (they are older, foundational work).
- I found no public patch set that fixes TCG semantic tells.

## 5. Windows guest-image hardening (artifacts, realism, aging, activity)

### Takeaway
Guest hardening is a static disk-image property: registry, drivers, files, hardware profile, wear-and-tear. It is fully compatible with deterministic snapshot-resume tracing, and is arguably the highest-yield work for a TCG sandbox. "Wear-and-tear" artifacts are a strong evasion vector: the S&P 2017 study reports 92.86% evasion accuracy against all tested sandboxes.

### Cited Findings
- "Spotless Sandboxes" (IEEE S&P 2017, foundational) showed that malware can evade all tested sandboxes with 92.86% accuracy using wear-and-tear artifacts of real use (browser history, recent files, logs, uptime, and so on). — [Miramirkhani et al.](https://www.securitee.org/files/wearntear-oakland2017.pdf)
- Typical Windows API checks: disk size and free space under threshold (20 GB / 10 GB examples), `GetPwrCapabilities` ThermalControl, plus API hooking as a countermeasure. — [eShard, Aug 2025](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- WMI fan and sensor classes are empty in QEMU guests (zhaodice known issue). They can be filled via SMBIOS type 27/28 binary entries. — [zhaodice](https://github.com/zhaodice/qemu-anti-detection), [wbenny 2025](https://wbenny.github.io/2025/06/29/i-made-my-vm-think-it-has-a-cpu-fan.html)
- VMwareCloak renames and removes VM drivers, files and registry keys, and kills VM tool processes. Tested on Windows 7 and 10. — [VMwareCloak](https://github.com/hartl3y94/vmwarecloak)
- VMCloak (Cuckoo ecosystem) automates sandbox VM creation with hardening. — [Avira on VMCloak](https://avira.com/en/blog/vmcloak-create-virtual-machine-easy-way)
- al-khaser catalogs the guest-visible checks: registry keys, files, MAC OUI, processes, WMI, hardware sizes. It is a useful self-test suite, alongside Pafish. — [al-khaser](https://github.com/ayoubfaouzi/al-khaser)
- AMTSO's Sandbox Evaluation Framework (Mar 2025) includes an anti-evasion criterion, and asks vendors to document known blind spots. — [AMTSO 2025](https://www.amtso.org/wp-content/uploads/2025/03/AMTSO-Sandbox-Evaluation-Framework_FINAL_2025-03.pdf)
- A 2025 paper describes a sandbox that automatically evolves its environment to counter sandbox detection. It is evaluated on 81 Gh0st samples against the ThreatBook sandbox. — [Computer Applications and Software 2025](https://www.shcas.net/en/article/doi/10.3969/j.issn.1000-386x.2025.01.044)
- A longitudinal study cited by eShard found only about 20% of samples used VM detection, versus about 80% using anti-debugging. — [arXiv 2112.11289 via eShard](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)

### Inferences
- For this environment the cheap static wins are:
  - disk at least 100 GB (sparse qcow2 costs nothing);
  - 4 GB RAM, which is borderline, while 8 GB is common for checks;
  - 2 vCPUs, which passes most "fewer than 2 cores" checks;
  - a realistic username and hostname;
  - installed software, browser profiles, recent docs, a populated event log, and Defender state;
  - no QEMU guest agent or virtio drivers;
  - a non-QEMU MAC OUI. The network is absent, but the NIC may still be enumerable.
- All of these are baked into the base image before the boot snapshot, so they add no runtime nondeterminism.
- Uptime and "recent user activity" checks (GetTickCount, last-input time, mouse movement):
  - Snapshot resume gives a fixed uptime, which is good if the snapshot was taken after a long virtual uptime.
  - Mouse and keyboard simulation must be driven by virtual time (icount-scheduled QMP input events, or a guest-side scheduled script), not host timers, or it breaks determinism.
- Hardening should be re-verified with Pafish and al-khaser inside the guest, run as normal samples through the tracer.

### Gaps
- I found no public Hatching/Tria.ge or ANY.RUN engineering write-ups on their hardening practice in this pass.
- I found no CAPE guest-side hardening documentation beyond the host script.

## 6. Transparent analysis systems in literature, and which ideas apply to an emulator tracer

### Takeaway
Foundational transparent systems (Ether 2008, BareCloud 2014, MalT 2015, LO-PHI 2017) escape emulator tells by moving off the emulator: to hardware virtualization, bare metal, SMM, or physical instrumentation. For a TCG tracer, the transferable ideas are BareCloud-style differential detection (flag samples whose TCG behaviour diverges from a reference) and minimising in-guest artifacts. I found little new 2022-2026 transparent-analysis work.

### Cited Findings
- Ether (CCS 2008): an external analyzer using hardware virtualization extensions, claimed transparent. Later work showed samples fingerprinting Ether via its Xen dependency. — [Ether paper](https://ether.gtisc.gatech.edu/ether_ccs_2008.pdf), [via BareCloud](https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-kirat.pdf)
- BareCloud (USENIX Sec 2014): runs samples on bare metal, an emulator (Anubis), Ether and VirtualBox, and flags evasion from behavioural deviation. Its limitation: no deviation shows if all systems are evaded. — [BareCloud](https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-kirat.pdf)
- MalT (2015): bare-metal analysis using SMM-based debugging and the PMU. — [survey via memanalysis notes](https://tristartom.github.io/teaching/15s-cis700/others/memanalysis.pdf)
- LO-PHI (NDSS 2017): physical-host instrumentation (memory/disk taps) to remove software artifacts. It criticises BareCloud's detectable artifacts. — [LO-PHI](https://www.ndss-symposium.org/wp-content/uploads/2017/09/lo-phi-low-observable-physical-host-instrumentation-malware-analysis.pdf)
- Surveys of evasion and counter-evasion: Bulazel and Yener 2017, and Afianian et al. — [ACM survey](https://dl.acm.org/doi/pdf/10.1145/3150376.3150378), [arXiv 1811.01190](https://arxiv.org/pdf/1811.01190)
- Recent adjacent work:
  - symbolic execution as an alternative to sandboxing evasive samples (Computers & Security 2025) — [Vouvoutsis et al.](https://www.sciencedirect.com/science/article/pii/S016740482400498X);
  - an in-kernel forensics engine for evasive attacks (2025) — [arXiv 2505.06498](https://arxiv.org/pdf/2505.06498);
  - Laccolith, hypervisor-based adversary emulation with anti-detection (2023) — [arXiv 2311.08274](https://arxiv.org/pdf/2311.08274).

### Inferences
- The project's det tracer is well placed to do BareCloud-style evasion detection at low cost: replay the same sample under two hardening profiles (stock vs hardened CPUID/SMBIOS/strings) and diff the traces. Because execution is deterministic, any divergence is attributable to the config change, not to noise.
- The tracer's TCG plugin itself is invisible to the guest except through timing. Under icount, plugin cost does not change guest time, a transparency property Ether-style systems lacked. Memory note: kernel_pc_relevant scan slowdown affected host time, not guest-visible time.

### Gaps
- I found no 2022-2026 bare-metal or hardware-transparent analysis system comparable to LO-PHI.
- The UBER (2024) emulation-based sandbox mentioned in a search snippet could not be verified.

## 7. Record/replay or deterministic execution combined with anti-evasion

### Takeaway
Record/replay has mainly been used for retrospective deep analysis (Malrec on PANDA) and for heterogeneous replay to defeat emulation-evasion (V2E: record on virtualization, replay on an emulator). V2E is the closest prior art to "deterministic emulator plus anti-evasion". The idea maps directly onto this setup: the transparency problem is moved to the recording side.

### Cited Findings
- Malrec uses whole-system deterministic record and replay (PANDA, QEMU-based) to capture full traces of malware runs for retrospective analysis. — [Malrec](https://par.nsf.gov/servlets/purl/10084747)
- V2E (Yan et al.) uses "precise heterogeneous replay": it records on a virtualized system and replays in an emulator for transparent analysis. It was evaluated on 14 emulation-evasive samples. — [ACM survey summarising V2E](https://dl.acm.org/doi/pdf/10.1145/3150376.3150378)
- NDSS 2021 records with PANDA and replays to add instrumentation, noting the requirement that syscall patterns be deterministic. — [Does Every Second Count?](https://www.ndss-symposium.org/wp-content/uploads/ndss2021_4C-5_24475_paper.pdf)
- SaMOSA (2025) argues that replaying whole traces or packets misses condition-dependent behaviour, and proposes on-demand C2 response replay. — [arXiv 2508.14261](https://arxiv.org/pdf/2508.14261)
- QEMU's record/replay depends on icount and is incompatible with MTTCG. — [QEMU icount docs](https://www.qemu.org/docs/master/devel/tcg-icount.html)

### Inferences
- A V2E-like pipeline for this project would record a sample under KVM, with real CPUID and timing and a hardened image, then replay under det TCG with the plugin tracer.
  - Not available without cross-accelerator replay support. Upstream QEMU record/replay is TCG-only.
  - The practical substitute is the differential-hardening approach in section 6.
- Snapshot resume plus icount gives exactly the property needed to measure whether a countermeasure changed a sample's behaviour (n>1 runs should be bit-identical). This is consistent with the "variance before claiming" practice: do the A/B diff on deterministic replays rather than single runs.

### Gaps
- I found no published work combining deterministic QEMU icount execution with systematic anti-evasion hardening of the emulator itself.
- I found no 2024-2026 record/replay plus anti-evasion paper beyond SaMOSA.
