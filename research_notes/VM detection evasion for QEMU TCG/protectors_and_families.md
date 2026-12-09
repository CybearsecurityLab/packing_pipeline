# Anti-VM / anti-emulation / anti-sandbox checks in commercial protectors and current Windows malware families (2023-2026 emphasis)

Summary table. Each cell is cited in the sections below. "?" means no source found.

| Product / family | Concrete checks documented | Reaction on detection | QEMU-relevant? | Source year |
|---|---|---|---|---|
| Themida / WinLicense 3.x | Anti-Debugger (kernel + user debuggers), Anti-Sandbox (file/registry-virtualising sandboxes), Detect File/Registry Monitors, VM check gated by "Allow execution under VMWare/Virtual PC" | Message box "Sorry, this application cannot run under a Virtual Machine" then quit (user reports); configurable SecureEngine dialogs | Not documented for QEMU specifically | Oreans help (current), forum reports (2020 and older) |
| VMProtect 3.6+ | CPUID hypervisor bit + vendor leaf; trap-flag + forced VM exit (RDTSC/CPUID) EIP trick; NtQuerySystemInformation(SystemFirmwareTableInformation) FIRM + RSMB (SMBIOS vendor/UUID, VBoxVer/VBoxRev); sbiedll.dll; PEB/DebugPort/DebugObject/ThreadHideFromDebugger/CloseHandle/DR regs; Windows build checks + direct syscalls | Shows a (customisable) message and stops | CPUID bit 31 and SMBIOS strings would hit default QEMU/KVM | 2023 |
| Enigma Protector 7.x/8.x | "Checkup of Virtualization Tools" (list in image, not text); Hyper-V check fires when Hyper-V is merely enabled | Terminate execution, optional message box | ? | Manual (current), forum (v7.10) |
| Obsidium | No source found | ? | ? | - |
| GuLoader (NSIS-wrapped shellcode) | NtQueryVirtualMemory walk of all pages for DJB2-hashed VM strings; VM driver names (vmmouse.sys etc.); CPUID bit 31 + RDTSC timing; EnumWindows < 12 windows; MsiEnumProducts; EnumServicesStatus; QEMU strings / QEMU guest agent; VEH-driven control flow with 5 exception types by 2024-25; DR0-7 + 0xCC checks; ThreadHideFromDebugger; DbgBreakPoint patch | TerminateProcess / error + terminate; deliberate crash from VEH | Yes: QEMU strings, qemu guest agent, exception-heavy flow and RDTSC timing | 2022-2026 |
| Lumma (LummaC2 v4.0+) | Cursor sampled 5x at 50 ms, angle < 45 deg = human; GPU config checks; resource checks | Halts and keeps polling until human-like mouse movement (stall, not exit) | No mouse input in a headless tracer = never detonates | Nov 2023 |
| StealC | CPU-count sandbox check (V1); VM detection routines (V2); locale RU/UA/BY/KZ/UZ; embedded expiry date | Terminate on locale; skip all activity if expired; terminate if C2 registration fails | Indirect (CPU count, C2 dependency) | 2024-2026 |
| Amadey | Keyboard layout 0419/0422/0423 | Skips credential/clipboard theft (decoy-ish partial behaviour) | No | 2026 |
| XWorm 3.x+ | WMI Win32_ComputerSystem Manufacturer/Model vs "vmware", "VirtualBox", "VIRTUAL", "Microsoft Corporation"; SbieDll.dll; CheckRemoteDebuggerPresent; disk size, sleep, USB registry (newer samples) | Exit at first failed check | Model "Standard PC (i440FX/Q35)" not in list; disk-size/sleep could still trip | 2023-2024 |
| SmokeLoader | IDE/SCSI Enum registry subkeys containing "qemu", "virtio", "vmware", "vbox", "xen"; process list incl. qemu-ga.exe, qga.exe; VM module names; analysis tools (procmon, procexp, Autoruns) | Exit | Yes, explicitly (qemu, virtio, qemu-ga) | 2019-2024 |
| Remcos (via PrivateLoader chain) | VM, locale, timezone, analysis-tool enumeration; SbieDll.dll (2018) | Exits before main code | ? | undated / 2018 |
| Vidar / RedLine | VirtualBox ACPI registry values; BIOS info from registry; country code geofence | ? | VBOX-specific | 2021 sandbox reports (old) |
| DarkTortilla, RogueRobin, UBoatRAT | Hyper-V/QEMU/VPC/VBox/VMware; WMI BIOS version contains "qemu"/"bochs" | ? | Yes | MITRE (various years) |
| PrivateLoader, CryptBot, RisePro | No specific check list found | ? | ? | - |

## Themida / WinLicense (Oreans): checks, defaults, and reaction

### Takeaway
Oreans documents its protections only at the option level (anti-debugger, anti-sandbox, file/registry monitors, VM allow/deny); all options are on by default, but VM execution is *allowed* by default, so VM blocking is an explicit author choice. When blocking is on, the observed reaction is a message box and quit, not a silent stall.

### Cited Findings
- Oreans help states all protection options are enabled by default; options include "Anti-Debugger Detection" (detects kernel or software debuggers), "Anti-Sandbox" (detects sandbox applications that virtualise file and registry access), "Detect File/Registry Monitors", "Anti-File Patching", and "Perform Protection checks on VM macros" — [Oreans Themida help: Protection Options](https://oreans.com/help/tm/hm_protection-options.htm)
- The VM-related setting is "Allow execution under VMWare/Virtual PC" (covers VMware, Virtual PC, VirtualBox); it is enabled by default, i.e. VM execution permitted unless the author unchecks it — [Oreans help](https://oreans.com/help/tm/hm_protection-options.htm)
- A Themida 3.0.7 configuration guide lists "Allow execution under VMWare/Virtual PC" enabled in both its simplest and most aggressive configurations, alongside a separate Anti-Sandbox option — [chosen-instruction-attack obfuscator configurations](https://chosen-instruction-attack.github.io/docs/prologue/obfuscator_configuration)
- On Anti-File Patching detection SecureEngine shows the customisable dialog MSG_ID_FILE_CORRUPTED (editable, or handled via plugin DLL); the help does not state the reaction for VM/debugger detection — [Oreans help](https://oreans.com/help/tm/hm_protection-options.htm)
- Themida 3.1.8.0 changelog: "Improved VMWare/VirtualBox detection" (no detail on which checks) — [Softpedia Themida changelog](https://www.softpedia.com/progChangelog/Themida-Changelog-18595.html)
- Observed reaction when VM blocking is on: message box "Sorry, this application cannot run under a Virtual Machine" and the program quits (Wine bug 48789, March 2020, Themida-protected game; OLDER) — [WineHQ bug 48789](https://www.winehq.org/pipermail/wine-bugs/2020-March/530977.html); same message reported in Parallels VMs — [Parallels forum thread](https://forum.parallels.com/threads/thermida-sorry-this-application-cannot-run-under-a-virtual-machine.328024/)
- Wine commenters note that the packager can disable Themida's built-in "Virtual Machine Compatibility Mode", and that parts of the VM checks cannot be satisfied under Wine by design — [WineHQ list thread](https://list.winehq.org/mailman3/hyperkitty/list/wine-bugs@winehq.org/thread/44JK73UJZJOBKL65EE32FUYVQGNBGBDW)
- Themida Demo 2.4.5.0 crashing on start under Wine (older; shows crash, not message, as another failure mode under non-native environments) — [WineHQ bug 49121](https://list.winehq.org/archives/list/wine-bugs@list.winehq.org/thread/O53SSI476OZHPML74AXNQ2HIQM57D3FA)
- A VMware-hiding project (VmwareHardenedLoader) claims to defeat Themida's anti-VM by patching firmware tables (SMBIOS/ACPI) at runtime, implying Themida reads firmware tables (unverified, community tool) — [VmwareHardenedLoader README](https://raw.githubusercontent.com/hzqst/VmwareHardenedLoader/master/README.md)

### Inferences
- Because VM blocking is opt-out-off by default, a Themida sample showing "no unpacking" under QEMU TCG is not necessarily VM-detected; anti-debug/anti-sandbox (on by default) and the very heavy SecureEngine virtualised code (slow under TCG) are equally plausible. A visible MessageBox call before exit in a trace would distinguish VM detection.
- If Themida reads SMBIOS like VMProtect does, default QEMU SMBIOS strings ("QEMU", "Standard PC") could trigger it, but this is not documented for QEMU.

### Gaps
- No 2023-2026 public reverse-engineering write-up enumerating Themida 3.x's concrete VM checks (CPUID, SMBIOS, etc.) was found.
- No report of Themida 3.x behaviour specifically under QEMU or QEMU TCG found.

## VMProtect 3.x: options, concrete checks, packing vs virtualisation-only

### Takeaway
VMProtect's "Virtualization tools" option is concrete and well documented by RE work: CPUID hypervisor bit/vendor, SMBIOS/firmware tables via NtQuerySystemInformation, trap-flag VM-exit tricks, and Sandboxie DLL. Detection produces a message and stop. Packing is a separate option, so a VMProtect binary need not unpack anything at runtime.

### Cited Findings
- Official manual: the Virtualization Tools option "prohibits executing the protected file in various virtual environments" (VMware, Virtual PC, VirtualBox, Sandboxie); if a debugger is detected "a corresponding message is shown and the program stops execution"; messages are customisable — [VMProtect user manual: working with VMProtect](https://vmpsoft.com/support/user-manual/working-with-vmprotect)
- Packing "packs the whole application and unpacks it in the memory at the startup" — listed as a distinct option from virtualisation/mutation — [VMProtect overview](https://vmpsoft.com/vmprotect/overview); options section — [vmpsoft 25 options section](https://vmpsoft.com/25-options-section.html)
- RE of a VMProtect 3.6+ sample (Feb 2023): VM checks = CPUID hypervisor bit and hypervisor vendor; Trap Flag tricks with forced VM exit via RDTSC/CPUID where reported EIP reveals older VirtualBox; NtQuerySystemInformation(SystemFirmwareTableInformation) reading FIRM and RSMB tables (BIOS vendor, system UUID, VirtualBox "VBoxRev"/"VBoxVer" OEM fields); presence of sbiedll.dll. Debugger checks = PEB.BeingDebugged, ProcessDebugPort, ProcessDebugObjectHandle, NtSetInformationThread(ThreadHideFromDebugger), CloseHandle with invalid handle, non-zero DR registers in exception CONTEXT. Also built-in syscall tables per Windows build (KUSER_SHARED_DATA build number, NTDLL version resource) and syscall-number extraction from a fresh NTDLL disk mapping; falls back to NTDLL exports if stubs not found. Also inspection of BIOS option-ROM ranges. — [cyber.wtf: Defeating VMProtect's Latest Tricks (2023)](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)
- CPUID leaf 1 ECX bit 31 is set by hypervisors and zero on physical CPUs — [VMware KB 1009458](https://kb.vmware.com/s/article/1009458)
- Firmware table technique: scanning raw SMBIOS/ACPI tables for "VMware", "VirtualBox" etc. — [Check Point Evasions: firmware tables](https://evasions.checkpoint.com/src/Evasions/techniques/firmware-tables.html)
- Community bypasses: disable CPUID hypervisor bit in .vmx and patch firmware-table responses with a driver — [bypass_vmp_vm_detect](https://github.com/ALEHACKsp/bypass_vmp_vm_detect); patch VMware BIOS ROM and SMBIOS strings — [teletype bypass-vm-checks](https://teletype.in/@blackrine/bypass-vm-checks); hidden-VM deployment guide for VMProtect — [r0ttenbeef](https://r0ttenbeef.github.io/Deploy-Hidden-Virtual-Machine-For-VMProtections-Evasion-And-Dynamic-Analysis)
- A 2021 paper analyses VMProtect 3.5.0 debugger and virtualisation tools detection with Pin-based bypass (OLDER) — [KoreaScience 2021](https://koreascience.or.kr/article/JAKO202106153172639.pdf)
- Anecdote: enabling user-mode debugger detection in VMProtect 3.5.1 broke a DLL under Wine — [vmpsoft forum](https://vmpsoft.com/forum/viewtopic.php?p=31229)

### Inferences
- Under QEMU TCG with default settings, CPUID.1:ECX[31] is typically reported set for KVM-style CPU models and SMBIOS reports "QEMU"; either would trip VMProtect's VM option if the author enabled it. Result: message + stop, i.e. a trace showing an early MessageBox/ExitProcess with no unpacking.
- The trap-flag/VM-exit trick depends on hardware-virtualisation exit semantics; TCG may behave differently (not documented either way).
- If the author enabled only virtualisation (no packing), there is no runtime unpacking to observe at all, so "no unpacking" can be correct behaviour rather than evasion.

### Gaps
- No source states which VMProtect options are on by default in 3.x project templates.
- No source on VMProtect behaviour specifically under QEMU TCG.

## Enigma Protector, Obsidium, and other protectors seen in malware

### Takeaway
Enigma documents a generic "Checkup of Virtualization Tools" with terminate + optional message; per-hypervisor details are in an image only. Nothing citable was found for Obsidium's anti-VM features.

### Cited Findings
- Enigma "checkup of Virtualization Tools" checks whether the file runs under virtual machines; options "Terminate Execution" and show a message before termination (editable via "Design Message"); more VMs can be added by contacting support; also an API EP_CheckupVirtualizationTools for author-controlled reaction — [Enigma manual](https://enigmaprotector.com/en/help/manual/programoverview-checkup-virtualizationtools); Russian manual — [Enigma manual (ru)](https://enigmaprotector.com/ru/help/manual/programoverview-checkup-virtualizationtools)
- Enigma v7.10 forum: the Hyper-V check fires when Hyper-V is merely enabled on the host; support confirmed it checks whether Hyper-V is currently enabled — [Enigma forum](https://enigmaprotector.com/forum/viewtopic.php?p=35210)
- Enigma 8.00 released 28 Jan 2026 per vendor site — [enigmaprotector.com](https://enigmaprotector.com/)
- ANY.RUN overview of packers/crypters in malware (general context) — [ANY.RUN: packers and crypters in malware](https://any.run/cybersecurity-blog/packers-and-crypters-in-malware/)

### Inferences
- Enigma's reaction is visible (message) or a clean termination; with the API variant, the author can choose silent/decoy behaviour.

### Gaps
- No citable Obsidium documentation or RE write-up on anti-VM was found.
- No sources found on anti-VM in MEW, Mystic, or ASPack; the brief's assumption that ASPack/MEW lack anti-VM is plausible but unverified here.
- Exact list of VMs Enigma checks (incl. QEMU) is only in a manual image.

## Current malware families and loaders (2024-2026): checks and reactions

### Takeaway
Modern stealers lean on cheap environmental gates (locale/keyboard, CPU count, WMI manufacturer, Sandboxie DLL, mouse movement) and react by exiting or by stalling until human input; the explicitly QEMU-aware families are SmokeLoader, GuLoader, DarkTortilla and RogueRobin.

### Cited Findings
- Lumma (LummaC2 v4.0, Nov 2023): samples cursor position five times at 50 ms intervals, treats deltas as vectors, angle < 45 deg considered human; otherwise halts malicious activity and keeps monitoring until human-like movement is seen; v4.0 also added control-flow flattening, XOR strings, crypter requirement — [BleepingComputer](https://www.bleepingcomputer.com/news/security/lumma-stealer-malware-now-uses-trigonometry-to-evade-detection/amp/); [The Hacker News](https://thehackernews.com/2023/11/lummac2-malware-deploys-new.html?hl=en); primary (403 when fetched) — [Outpost24](https://outpost24.com/blog/lummac2-anti-sandbox-technique-trigonometry-human-detection/)
- Lumma also queries system resources and GPU configuration for sandbox detection — [MITRE ATT&CK T1497.001](https://attack.mitre.org/techniques/T1497/001/)
- StealC V1 (2023-2024): CPU-count sandbox check; terminates on certain Russian-speaking locales; V2 adds RC4 strings and VM detection routines — [Acronis TRU StealC](https://www.acronis.com/en/tru/threat-catalog/malware/infostealers/stealc/)
- StealC (Microsoft, June 2026): embedded expiration date (skips all activity if expired); terminates if default language is RU/UA/BY/KZ/UZ; single-instance event; terminates if C2 registration fails. Amadey: keyboard layouts 00000419/00000422/00000423 set a flag that skips credential and clipboard stealing; mutex single-instance. Microsoft describes no VM/sandbox checks for either — [Microsoft Security blog 2026-06-24](https://microsoft.com/en-us/security/blog/2026/06/24/stealc-and-amadey-breaking-down-infostealers-and-the-cybercrime-services-that-deliver-them)
- XWorm V3.1 (Sept 2023): WMI "Select * from Win32_ComputerSystem" checking for VMware/VirtualBox; SbieDll.dll check; CheckRemoteDebuggerPresent — [The Hacker News](https://thehackernews.com/2023/09/inside-code-of-new-xworm-variant.html); [ANY.RUN](https://any.run/cybersecurity-blog/?p=5617); manufacturer compared against "vmware"/"VirtualBox" and program exits at first check — [Tablog](https://tablog.pages.dev/en/posts/007-decoding-xworm-antidebug); strings "Microsoft Corporation", "VIRTUAL", "vmware", "VirtualBox" — [Karim Gomaa](https://karim-gomaa.github.io/malware-analysis/Xworm); newer sample with WMI, disk-size, sleep and USB-registry checks — [Group-IB detonation report](https://detonation.group-ib.com/report/70121517-6ba7-452d-a9de-16fe112f922f)
- SmokeLoader: enumerates IDE and SCSI Enum registry subkeys and exits if any contain "qemu", "virtio", "vmware", "vbox", "xen" — [n1ght-w0lf](https://n1ght-w0lf.github.io/malware%20analysis/smokeloader); Check Point (2019, OLDER) describes same substrings under a different path — [Check Point 2019](https://research.checkpoint.com/2019/2019-resurgence-of-smokeloader/); process list includes qemu-ga.exe, qga.exe, windanr.exe plus VM module names (VMRay, updated 2024-12-02) — [VMRay](https://www.vmray.com/malware-analysis-spotlight-smoke-loader/); analysis tools Autoruns/procexp/procmon — [amr-git-dot](https://amr-git-dot.github.io/malware%20analysis/SmokeLoader/); MITRE: "scans processes to perform anti-VM checks" — [MITRE](https://attack.mitre.org/techniques/T1497/001/)
- Remcos in PrivateLoader chain: main code is not reached unless VM, locale, timezone and analysis-tool checks pass, otherwise it exits (date not shown) — [SonicWall](https://sonicwall.com/blog/remcos-is-pairing-with-privateloader-to-extend-its-capabilities); MITRE: searches for Sandboxie and VMware — [MITRE](https://attack.mitre.org/techniques/T1497/001/); 2018 sample checked SbieDll.dll (OLDER) — [PT Security](https://ptsecurity.com/ww-en/analytics/antisandbox-techniques)
- Vidar/RedLine sandbox reports (2021, OLDER): VirtualBox via ACPI registry values, BIOS info from registry, country-code geofence — [tria.ge 210901](https://tria.ge/210901-5bmxjspa5s); combined Amadey/CryptBot/RedLine/SmokeLoader/Vidar sample: sandbox detection via window names, process names, registry; evasive sleep loops — [Joe Sandbox](https://www.joesandbox.com/analysis/531707/0/executive); MITRE Vidar: "evade analysis environments and monitoring tools" — [MITRE](https://attack.mitre.org/techniques/T1497/001/)
- PrivateLoader is a PPI downloader orchestrating RedLine/Vidar etc.; chain maps to T1497 without specific checks — [VB2024 CrackedCantil paper](https://virusbulletin.com/uploads/pdf/conference/vb2024/papers/CrackedCantil-a-malware-symphony-delivered-by-cracked-software-performed-by-loaders-infostealers-ransomware-et-al.pdf)
- Other MITRE entries: DarkGate, Pikabot (system checks), Latrodectus (OS version, valid MAC address), Bumblebee (VM file paths and registry keys) — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)
- Prevalence: Maffia et al. (arXiv Dec 2021, >180K samples, Pin profiler) estimate ~20% of recent samples use VM detection and ~80% anti-debugging, and note prior studies disagree widely — [arXiv 2112.11289](https://arxiv.org/pdf/2112.11289); Kim et al. (IEEE Access 2022, 763,985 samples 2017-2020) found 16.21% use anti-analysis on average — [DOAJ / IEEE Access](https://doaj.org/article/c537fb9f49734e6db32ef264b54f7b8f)

### Inferences
- In an unattended QEMU TCG tracer, Lumma-style mouse gating produces an indefinite idle loop (not an exit), which looks like "no unpacking" with a live process. StealC expiry or dead C2 also produce no payload regardless of VM detection.
- Locale/keyboard geofences only matter if the guest is RU/CIS-configured; a default en-US guest passes.
- Sources for families show the reactions are mostly "exit"; "sleep/stall" is Lumma and evasive sleep loops; "partial/decoy" is Amadey's locale flag.

### Gaps
- No specific 2024-2026 anti-VM check lists found for RisePro, CryptBot, PrivateLoader, or current RedLine/Vidar.
- No 2023-2026 large-scale measurement paper on Windows evasion prevalence found (only 2021-2022).
- Which protector (Themida/VMProtect/etc.) each family is commonly wrapped in during 2024-2026 was not established by any source found.

## GuLoader specifically

### Takeaway
GuLoader is the most anti-analysis-dense family here: whole-process memory scans for hashed VM strings, VM driver/product/service enumeration, CPUID+RDTSC timing, window count, QEMU string and guest agent checks, and a VEH that redirects control flow through deliberate exceptions (5 exception types by 2024-25). Reactions are terminate or deliberate crash.

### Cited Findings
- CrowdStrike (Dec 19 2022): VEH via RtlAddVectoredExceptionHandler redirects control flow; checks INT3 codes, DR registers, EIP; terminates on extra 0xCC; checks API breakpoints before each call; ThreadHideFromDebugger; ProcessDebugPort; patches DbgBreakPoint/DbgUiRemoteBreakin; NOPs first 40 bytes after running. Anti-VM: NtQueryVirtualMemory over all pages for DJB2 hashes of VM strings (VMSwitchUserControlClass, VM3DService Hidden Window, VMDisplayChangeControlClass, vmtoolsdControlWndClass, ...) -> error + terminate; EnumDeviceDrivers vs vmmouse.sys, vm3dmp_loader.sys, vm3dmp.sys, vmusbmouse.sys -> error + terminate; two RDTSC around CPUID EAX=1, ECX bit 31 treated as hostile VM; EnumWindows count < 12 -> TerminateProcess; MsiEnumProductsA/MsiGetProductInfoA vs virtualisation software; OpenSCManager/EnumServicesStatusA — [CrowdStrike](https://www.crowdstrike.com/en-us/blog/guloader-dissection-reveals-new-anti-analysis-techniques-and-code-injection-redundancy/); mirrored March 2023 — [Cloud Security Alliance](https://cloudsecurityalliance.org/blog/2023/03/22/malware-analysis-guloader-dissection-reveals-new-anti-analysis-techniques-and-code-injection-redundancy)
- SonicWall (May 31 2023): order of checks includes memory scan for analysis tool strings, Heaven's Gate under x64, "checks for QEMU emulator-related strings", DbgBreakPoint patch, EnumWindows, ThreadHideFromDebugger, EnumDeviceDrivers, MsiEnumProducts, EnumServicesStatus, DebugPort; VEH handles ACCESS_VIOLATION, SINGLE_STEP, BREAKPOINT; DR hit sets ContextRecord to 0 so malware crashes — [SonicWall](https://www.sonicwall.com/blog/guloader-demystified-unraveling-its-vectored-exception-handler-approach)
- MITRE: GuLoader checks for the QEMU guest agent — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)
- Spamhaus: shellcode variant checks VMware, VirtualBox and QEMU tools plus debuggers/sandboxes — [Spamhaus](https://submit.spamhaus.org/resources/dissecting-the-new-shellcode-based-variant-of-guloader-cloudeye/)
- McAfee: deliberately sets the trap flag to force single-step exceptions as an analysis check — [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/guloader-campaigns-a-deep-dive-analysis-of-a-highly-evasive-shellcode-based-loader/)
- Zscaler (Feb 9 2026): exception types by year — 2022 BREAKPOINT; 2023 + SINGLE_STEP, ACCESS_VIOLATION; 2024-2025 + ILLEGAL_INSTRUCTION (0xC000001D), PRIVILEGED_INSTRUCTION (0xC0000096); 0xCC check at jump destination removed later; 2024 handler verifies hardware breakpoints; DJB2^XOR hashing — [Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/technical-analysis-guloader-obfuscation-techniques)
- NSIS-3 GuLoader built March 2025: padded installer, APIs via stock System.dll plugin, RDTSC-driven stall loops, CheckRemoteDebuggerPresent and OutputDebugStringW resolved (single independent blog) — [taogoldi](https://taogoldi.github.io/reverse-engineer/blog/guloader-nsis-shellcode-loader/)
- The Hacker News (Dec 2023) summary of the VEH technique history — [The Hacker News](https://thehackernews.com/2023/12/researchers-unveal-guloader-malwares.html?m=1)

### Inferences
- Under QEMU TCG, the RDTSC/CPUID timing check is likely to fail (TCG CPUID is emulated slowly; RDTSC deltas large), CPUID bit 31 may be set depending on CPU model, and the < 12 window count is easily tripped in a minimal guest. Any of these terminates before the payload is decrypted, so NSIS GuLoader samples in EMBER would show the NSIS stage and shellcode but no final payload.
- The exception-driven control flow means correct emulation of illegal/privileged-instruction and single-step exceptions is required; any TCG fidelity deviation there causes a crash, which would also look like "no unpacking".
- "Counting memory pages" in the brief corresponds to the NtQueryVirtualMemory full-process walk for hashed VM strings (CrowdStrike), not a page count.

### Gaps
- No 2024-2026 source details GuLoader's exact QEMU string list or the RDTSC threshold.
- No source confirms whether environment checks feed into the payload decryption key.

## Reports of malware specifically detecting QEMU or emulators

### Takeaway
Explicit QEMU checks in Windows malware are documented but less common than VMware/VirtualBox checks: registry Enum strings ("qemu", "virtio"), qemu-ga process, WMI BIOS strings, and generic "QEMU strings". No 2023-2026 report of Windows malware targeting TCG-specific behaviour was found.

### Cited Findings
- SmokeLoader: "qemu"/"virtio" in IDE/SCSI Enum registry; qemu-ga.exe/qga.exe processes — [n1ght-w0lf](https://n1ght-w0lf.github.io/malware%20analysis/smokeloader); [VMRay](https://www.vmray.com/malware-analysis-spotlight-smoke-loader/)
- GuLoader: QEMU guest agent and QEMU strings — [MITRE](https://attack.mitre.org/techniques/T1497/001/); [SonicWall 2023](https://www.sonicwall.com/blog/guloader-demystified-unraveling-its-vectored-exception-handler-approach)
- DarkTortilla detects Hyper-V, QEMU, Virtual PC, VirtualBox, VMware, Sandboxie; RogueRobin uses WMI BIOS version for VBOX/bochs/qemu/virtualbox/vm; UBoatRAT checks VMware/VirtualBox/QEmu — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)
- eShard explains TCG translation-block execution creates timing/interrupt behaviour differing from real CPUs, which anti-emulation checks can exploit — [eShard](https://www.eshard.com/blog/windows-anti-vm-detection-bypass)
- Academic (OLDER): QEMU-detection checks (2007) — [Raffetseder et al. ISC07](https://www.auto.tuwien.ac.at/~chris/research/doc/isc07_detection.pdf); automated defeat of anti-emulation in QEMU (2009) — [Kang et al.](https://people.eecs.berkeley.edu/~dawnsong/papers/2009%20emulating%20p11-kang.pdf); ARM instruction deviations real vs QEMU used to evade PANDA (2021) — [arXiv 2105.14273](https://arxiv.org/pdf/2105.14273)
- QEMU hardening patches change device names, serials and SMBIOS strings to avoid fingerprinting (indicates these are the common fingerprints) — [qemu-anti-detection](https://github.com/zhaodice/qemu-anti-detection)

### Inferences
- For the tracer, the highest-yield hardening targets implied by sources are: CPUID hypervisor bit/vendor leaf, SMBIOS/ACPI OEM strings, virtio/QEMU device names in Enum registry, no qemu-ga, realistic window count, mouse movement, CPU count, disk size, and RDTSC behaviour.

### Gaps
- No 2023-2026 Windows malware report found that targets TCG-specific semantics (e.g. translation-block timing, instruction-level deviations) rather than QEMU strings/devices.
