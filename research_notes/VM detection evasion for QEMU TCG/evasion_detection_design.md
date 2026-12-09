# Detecting VM/emulator/sandbox-detection checks from inside a QEMU TCG tracer (evasion_suspected flag)

Scope note: research was done via web search and fetch, 2026-11-23. Several primary PDFs (BareCloud, MalGene, Disarm, BluePill TIFS) were only seen as abstracts or metadata pages. The full texts of Maffia et al. (Pepper, arXiv 2112.11289) and the 2026 VUT/Gen Digital CAPEv2 poster were extracted and read. "Inferences" are design reasoning for our tracer (QEMU TCG, icount, qemu64, Win10 x64 guest, no API hooks). They are not cited facts.

## 1. Prior systems that detect evasive behaviour by instrumentation or by comparing executions

### Takeaway
Two families exist:
- **Differential execution.** Run the sample in two or more environments and diff the behaviour: Balzarotti 2010, Disarm 2011, BareCloud 2014, MalGene 2015. This tells you *that* a sample evades, and MalGene also tells you *where*.
- **In-trace technique detection with mitigation.** Recognise the check itself: Pepper 2021, Galloro 2022, BluePill 2020, CAPE signatures, Antitoxin 2023.

The most useful single reference for our design is Maffia et al.'s Pepper. It gives concrete detection rules, a measured false-positive methodology, and per-technique benign-use rates. The 2020-2026 work adds environment fuzzing (Enviral), taint-guided multi-path forced execution (Antitoxin), and LLM-assisted localisation and bypass (Wang et al. 2024, ABLE 2026).

### Cited Findings

**Foundational work (pre-2020, flagged as older)**
- **Balzarotti et al., "Efficient Detection of Split Personalities in Malware", NDSS 2010.** It records a sample's OS interactions on an uninstrumented reference machine, replays the program deterministically in the analysis environment, and flags divergence. The authors report it efficiently detects samples using a variety of emulator-detection techniques. — [NDSS](https://www.ndss-symposium.org/?p=2501); [PDF](https://www.s3.eurecom.fr/docs/ndss10_split.pdf)
- **Lindorfer, Kolbitsch, Milani Comparetti, "Detecting Environment-Sensitive Malware" (Disarm), RAID 2011, LNCS 6961, pp. 338-357.**
  - It compares behaviour across several sandboxes and is agnostic to how the evasion is done.
  - It ran more than 1,500 samples in four sandboxes built on two monitoring technologies, and found previously unknown evasion techniques.
  - [iSecLab](https://iseclab.org/publications/lindorfer2011detecting_environment-sensitive/); [PDF](https://www.syssec-project.eu/m/page-media/3/disarm-raid11.pdf)
- **Kirat, Vigna, Kruegel, "BareCloud", USENIX Security 2014.** It detects evasive malware by comparing bare-metal behaviour against virtualized, emulated and hypervisor-based environments, with no in-guest monitoring component. — [PDF](https://sites.cs.ucsb.edu/~chris/research/doc/usenix14_barecloud.pdf)
- **Kirat & Vigna, "MalGene", CCS 2015, pp. 769-780.**
  - It uses bioinformatics sequence alignment on system-call traces from two environments to locate where behaviour diverges.
  - Data-flow analysis and data mining then identify the calls and data comparisons responsible. These form an "evasion signature".
  - Run on 2,810 evasive samples, it extracted signatures that grouped into 78 evasion techniques.
  - [iSecLab](https://iseclab.org/publications/kirat2015malgene_automatic/); [PDF](https://sites.cs.ucsb.edu/%7Evigna/publications/2015_CCS_MalGene.pdf)
- **SandPrint (Yokoyama et al., RAID 2016)** fingerprints sandboxes. 2,666 reports from 20 services clustered into 76 sandboxes, and a supervised classifier reliably told sandboxes from real systems. — [PDF](https://christian-rossow.de/publications/sandprint-raid2016.pdf)
- **Spotless Sandboxes (Miramirkhani et al., IEEE S&P 2017, not RAID 2016)** uses "wear-and-tear" artifacts (system age and usage). It works even against bare-metal sandboxes. — [PDF](https://www.securitee.org/files/wearntear-oakland2017.pdf)

**2020-2026 work**
- **BluePill / "On the Dissection of Evasive Malware", D'Elia, Coppa, Palmaro, Cavallaro, IEEE TIFS vol. 15, 2020.**
  - DBI-based, it hooks low- and high-level execution to neutralise environment fingerprinting and anti-debug checks.
  - It fast-forwards time against stalling, and includes taint tracking.
  - It follows an "observe-check-replace" method.
  - [TIFS PDF](https://s2lab.cs.ucl.ac.uk/downloads/tifs20.pdf); [Black Hat EU 2019](https://i.blackhat.com/eu-19/Wednesday/eu-19-Delia-BluePill-Neutralizing-Anti-Analysis-Behavior-In-Malware-Dissection.pdf); [InfoconDB](https://infocondb.org/con/black-hat/black-hat-europe-2019/bluepill-neutralizing-anti-analysis-behavior-in-malware-dissection)
- **Maffia, Nisi, Kotzias, Lagorio, Aonzo, Balzarotti, "Longitudinal Study of the Prevalence of Malware Evasive Techniques" (arXiv 2112.11289, 2021).**
  - Its Pin-based tool, Pepper, detects and circumvents 53 anti-dynamic-analysis techniques across 183,340 PE samples.
  - Datasets: goodware, APT, yearly 2016-2020 sets, and families.
  - [arXiv](https://arxiv.org/abs/2112.11289)
- **Pepper's results (Table II of the paper).**
  - "Evasive" share rose from 32.0% (2016) to 40.4% (2020) in malware. It was 29.6% in APT samples and 8.4% in goodware.
  - Average techniques per sample: 1.3 (goodware) and 1.7-2.1 (malware).
  - [arXiv PDF](https://arxiv.org/pdf/2112.11289)
- **Galloro, Polino, Carminati, Continella, Zanero, "A Systematical and Longitudinal Study of Evasive Behaviors in Windows Malware", Computers & Security 113, 2022.**
  - It systematises 92 evasive techniques and studies 45,375 samples from 2010-2019 against legitimate programs.
  - Evasive prevalence rose about 12% over the decade, and the techniques used shifted significantly.
  - Some techniques are malware-specific; others are shared with benign software.
  - A DBI-based tool was released.
  - [U. Twente](https://research.utwente.nl/en/publications/a-systematical-and-longitudinal-study-of-evasive-behaviors-in-win/); [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167404821003746)
- **Enviral (Gorter, Giuffrida, van der Kouwe, EuroSec 2023)** fuzzes the analysis environment to expose evasive and trigger-based behaviour, and compares itself against BluePill. — [PDF](https://download.vusec.net/papers/enviral_eurosec23.pdf)
- **Antitoxin (Sands journal, 2023)** does multi-path exploration guided by taint and branch probability for Windows x86, built on Intel Pin. Forced execution overcame evasive checks and exposed malicious behaviour in 10 real samples. — [Sands 2023](https://sands.edpsciences.org/articles/sands/full_html/2023/01/sands20230021/sands20230021.html)
- **Ruggia et al., AsiaCCS 2024 (Android).** 14% of malicious and 4% of benign samples refrain from running in an analysis environment that does not mitigate evasive checks. This is a useful baseline: benign software evades too. — [PDF](https://s3.eurecom.fr/docs/asiaccs24_ruggia.pdf)

**LLM-assisted work**
- **Wang, Luo, Li, Liu, "Unmasking the Shadows" (arXiv 2411.05982, v2 Apr 2025).** An LLM workflow pinpoints where anti-dynamic-analysis techniques are implemented in code. It located 87.80% of known implementations from public repositories, plus locations in 4 documented malware samples. — [arXiv](https://arxiv.org/abs/2411.05982)
- **ABLE (arXiv 2605.21821, May 2026)** uses an LLM to generate YARA-based bypass rules for sandbox anti-analysis checks, working with CAPE. Only an abstract-level description was seen. — [arXiv](https://arxiv.org/html/2605.21821v1)

### Inferences
- With det=on icount and blkdet, our tracer is already a near-ideal replay substrate for Balzarotti/MalGene-style diffing. We could run the same sample twice with one environment variable flipped and diff. Candidate variables: CPUID hypervisor bit, `tcg-cpuid`, SMBIOS strings, core count, and RAM size. Divergence then attributes the evasion to that variable, in the spirit of Pepper's FP method (section 4).
- MalGene's alignment-plus-dataflow approach maps onto our per-block exec trace. The divergence point is the first differing basic block, and the "evasion signature" is the compare/branch that consumed the environment-derived value.

### Gaps
- "Pirates/Kasper style" work could not be identified. No paper matching that description was found, and the reference should be clarified.
- Full texts of BareCloud, MalGene and BluePill were not read. Per-technique numbers from them are not included.
- Spotless/SandPrint are evasion-side papers rather than detection-side papers. They inform which artifacts to watch.
- No peer-reviewed 2024-2026 paper on ML classification of "is this trace evasive" was found within the search budget.

## 2. Instruction-level signals visible to a TCG plugin

### Takeaway
CPUID hypervisor-leaf queries (0x40000000+), IN on 0x5658, SIDT/SGDT/SLDT/STR, illegal-opcode probes, and RDTSC "sandwiches" are directly observable at translation time.

Raw presence of CPUID leaf 1 is useless as a signal. It occurs in more than 50% of all samples, goodware included, and 92% of such samples showed no behaviour change when it was mitigated. Signals must be filtered by (a) originating code region and (b) data flow from the result into a compare and conditional branch.

### Cited Findings

**Check Point's evasion encyclopedia**
- CPUID EAX=0x40000000 returns the hypervisor vendor string in EBX/ECX/EDX. Examples: "KVMKVMKVM", "VMwareVMware", "VBoxVBoxVBox", "Microsoft Hv", "XenVMMXenVMM", "prl hyperv", "bhyve bhyve". — [Check Point Evasions: CPU](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- CPUID EAX=1, test ECX bit 31, which is the hypervisor-present bit. — [Check Point](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- SIDT/SGDT, where the high byte of the base is 0xFF. SLDT, where the base is 0xDEAD0000. The page notes this no longer works on recent VMware. — [Check Point](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- VMware backdoor: EAX='VMXh' (0x564D5868), DX='VX' (0x5658), `in eax,dx`, then check whether EBX=='VMXh'. A variant scans ports VX/VY with commands 0x00-0x2B and treats "no exception" as VMware. — [Check Point](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- Illegal and exotic instructions. VirtualPC probes such as `0F 3F 0D 00` (more than 1,000 `0F 3F xx yy` variants), user-mode STI raising 0xC0000096, and `0F C7 C8 05 00`. Also MMX instructions that some emulators do not implement. — [Check Point](https://evasions.checkpoint.com/src/Evasions/techniques/cpu.html)
- Trap-flag single-step trick (Unit 42). Instructions that cause VM exits (CPUID, RDTSC, IN) behave differently with TF set under virtualization. — [Unit 42](https://unit42.paloaltonetworks.com/single-bit-trap-flag-intel-cpu/)

**Pepper's RDTSC sandwich rule**
- Two RDTSC within 50 instructions, following Oyama et al. Mitigation sets r2 = r1 + p·Δ with p alternating 0.5/0.05. This defeats both simple sandwiches and Locky's ratio trick, as verified with Al-Khaser. — [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)

**Pepper's cpuid_is_hypervisor (leaf 1, ECX bit 31)**
- It appeared in more than 50% of samples in every dataset.
- In the 10,000-sample with/without-mitigation test, 92±1% of samples behaved the same, so the authors excluded it as too FP-prone.
- MSVC inserts CPUID in the CRT initialisation routine. CPUID is also used for core counts and AES-NI detection.
- RDTSC changed behaviour in only 6% of samples when mitigation was disabled.
- [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)

**Pepper's "red area" filter**
- An instruction or API counts as an evasion attempt only if it originates from the sample's image, its allocated executable memory, non-standard DLLs, or code it injected into other processes.
- If it originates from Windows library code, it is discarded.
- Windows APIs such as GetMemoryErrorHandlingCapabilities and GetGamingDeviceModelInformation execute CPUID internally for legitimate reasons.
- [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)

**QEMU TCG's own fingerprint**
- QEMU added (2017) a "TCGTCGTCGTCG" vendor signature in leaf 0x40000000 under TCG, with a `tcg-cpuid=off` property to hide it.
- An earlier report noted that under `-cpu qemu64`, leaf 0x40000000 was clamped to max leaf 0xD and returned bogus data.
- In 2009, pure QEMU cleared the hypervisor bit while KVM set it. The 2017 code included CPUID_EXT_HYPERVISOR in the TCG feature set.
- [qemu-devel RFC](https://lore.kernel.org/all/20170505114621.GG12773@redhat.com/t/); [commit mirror](https://git.cs.tu-dortmund.de/SYS-OSS/FRET-qemu/src/commit/1ce36bfe6424243082d3d7c2330e1a0a4ff72a43); [2009 thread](https://lore.kernel.org/all/4A40E40B.8050107@us.ibm.com/T/)

**QEMU plugin API: callbacks**
- Callbacks: `vcpu_tb_trans_cb`, `vcpu_tb_exec_cb` and `vcpu_insn_exec_cb` (plus conditional `_cond_cb` variants), `vcpu_mem_cb`, `vcpu_discon_cb` (interrupt/exception/host call), `vcpu_syscall_cb`, `vcpu_syscall_filter_cb` and `vcpu_syscall_ret_cb`.
- Inline per-vCPU ops are also available.
- [QEMU TCG plugins docs](https://www.qemu.org/docs/master/devel/tcg-plugins.html)

**QEMU plugin API: register and memory access**
- Registers: `qemu_plugin_get_registers`, `read_register` and `write_register`, plus `qemu_plugin_set_pc`.
- Memory: `read_memory_vaddr` and `write_memory_vaddr`, with `hwaddr` variants and `translate_vaddr` (system mode only).
- Time control: `request_time_control` and `update_ns`.
- [QEMU TCG plugins docs](https://www.qemu.org/docs/master/devel/tcg-plugins.html)

### Inferences (implementation in our plugin)

**Translation-time opcode scan.** In `tb_trans_cb`, decode each insn's bytes (`qemu_plugin_insn_data`) and attach an exec callback only to interesting opcodes:
- CPUID `0F A2`
- RDTSC `0F 31` and RDTSCP `0F 01 F9`
- SIDT/SGDT `0F 01 /1 /0`, SLDT/STR `0F 00 /0 /1`, SMSW `0F 01 /4`
- IN `E4/E5/EC/ED`
- VMCALL `0F 01 C1` and VMMCALL `0F 01 D9`
- INT 2D `CD 2D`, INT3 `CC`, ICEBP `F1`
- `0F 3F`, `0F C7 C8`
- `0F 0B` UD2

Leave every other instruction uninstrumented. This preserves performance; compare the kernel-PC scan slowdown lesson in project memory.

**CPUID handling.** Read EAX before execution, and on the next instruction read EAX/EBX/ECX/EDX. Record leaf, subleaf, results, RIP and the module from introspection.
- Leaf 0x40000000-0x400000FF from user mode in the sample's red area is high-signal. Benign user apps rarely query hypervisor leaves. Drivers and runtimes such as .NET may, but those run in library or kernel code and are filtered by the red-area rule.
- Leaf 1 only counts if a dataflow check shows ECX bit 31 being tested.

**Taint-lite "check-then-branch" for leaf 1 (and leaf 0x40000000 strings).** After CPUID in red-area code, track the destination registers for up to N (for example 30) instructions:
- Look for `bt ecx,31` / `bt reg,1Fh`, `test ecx,80000000h`, `and reg,80000000h`, `shr reg,31` or `rol`, or a `cmp`/`strcmp` of EBX/ECX/EDX against a vendor-string immediate, followed by a Jcc or SETcc/CMOVcc.
- This can be done at TB granularity: the CPUID block and its successors usually sit in one function.
- Our per-block exec stream lets us record which Jcc direction was taken, which is evidence for the report.

**RDTSC handling.**
- Apply Pepper's rule: two RDTSC/RDTSCP in the same thread within at most 50 instructions, with a SUB of the two EDX:EAX results feeding a CMP/Jcc. "Same thread" means the same CR3 + TEB/GS base from introspection.
- In icount mode, deltas are deterministic functions of instruction count. Record Δ (TSC) and Δ (instructions).
- Under TCG, an RDTSC sandwich around CPUID will show a large Δ relative to bare metal, because CPUID is not a VM exit in TCG, though TCG is slow in wall-clock terms. Treat the pattern itself as the signal, not the Δ.

**SIDT/SGDT/SLDT/STR/SMSW** from CPL3 red-area code are rare in benign apps and count as medium-high signal. Note: on Windows 10 with UMIP-capable CPUs these may fault. qemu64 does not advertise UMIP, so they will succeed and return emulated values.

**IN instructions.** IN with DX=0x5658 or EAX=0x564D5868 is near-certain evidence of VMware detection. User-mode IN normally raises #GP (IOPL=0), so also record the resulting exception via `vcpu_discon_cb` and whether a SEH/VEH handler resumed execution.

**Exception-based probes.** UD2, `0F 3F`, INT 2D, ICEBP, or INT3 followed by a discontinuity of type exception and resumption at a handler inside the red area form a "probe via exception" pattern.
- The `discon_cb` gives from/to PCs.
- Correlate with KiUserExceptionDispatcher entry. Its address is resolvable from the ntdll export table via introspection.

### Gaps
- It was not verified whether the current QEMU qemu64 model sets CPUID.1:ECX[31] under TCG, or what leaf 0x40000000 returns in our build. We should test it empirically in-guest, because it determines whether samples *succeed* in detecting us. This matters for interpreting outcome signals.
- No published FP rate was found for hypervisor-leaf (0x40000000) queries specifically from user code.

## 3. API/syscall-level signals without API hooks

### Takeaway
Without API hooks, the three workable mechanisms are listed below. Mechanisms 1 and 2 give the same coverage as CAPE's hook-based signatures; mechanism 3 is a cheap supplement with higher FPs.

1. **SYSCALL interception.** Recognise `0F 05` at translation in user mode, read RAX (service number) and args (RCX/R10, RDX, R8, R9, stack), and decode per-build syscall tables. This also catches direct syscalls that bypass ntdll.
2. **Exec callbacks at export entry addresses.** Resolve these from loaded-module export tables via introspection, for APIs that never reach a syscall, such as GetCursorPos (win32u), GetTickCount (KUSER_SHARED_DATA) and cpuid-based APIs.
3. **Memory-write and string watching** for artifact strings.

### Cited Findings

**CAPE community signatures**
- Signatures are hook-based on registry APIs. `antivm_generic_cpu` matches RegQueryValueExA/W or NtQueryValueKey on `HARDWARE\DESCRIPTION\System\CentralProcessor\*\ProcessorNameString`, severity 3, category anti-vm, with an Office/Adobe process exclusion. — [antivm_generic_cpu.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antivm_generic_cpu.py)
- `antivm_generic_bios` matches reads of `HARDWARE\DESCRIPTION\System\SystemBiosVersion` or `VideoBiosVersion`, severity 3, mapped to T1497.001 and T1082. A single read triggers it. — [antivm_generic_bios.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antivm_generic_bios.py)
- Other CAPE anti-VM signatures:
  - Generic: antivm_generic_disk, _diskreg, _scsi, _services, _system, antivm_wmi, antivm_memory, antivm_network_adapter, antivm_display, antivm_dirobjects.
  - Per-vendor: vbox, vmware, hyperv, xen, parallels, vpc and bochs keys, files, libs, devices and mutexes.
  - antiemu_wine and antiemu_windefend.
  - [CAPE community signatures dir](https://github.com/CAPESandbox/community/tree/master/modules/signatures/windows)
- Anti-sandbox signatures include antisandbox_sleep, _mousemovement, _mouse_hook, _forehwnd, _systemparams, _volumeserial, _restart, _suspend, _unhook, _check_userdomain and _windowsactivation. — [CAPE community signatures dir](https://github.com/CAPESandbox/community/tree/master/modules/signatures/windows)

**CAPE antisandbox_sleep**
- It sums NtDelayExecution `Milliseconds` per process. "Infinite" sleeps are ignored, and skipped sleeps count toward "attempted".
- It triggers at ≥250,000 ms (250 s) and raises severity to 3 at ≥2,100,000 ms (35 min).
- Processes on a whitelist (dwm, adobearm, iexplore, acrord32, winword, excel, splwow64, powershell, outlook) are excluded.
- [antisandbox_sleep.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antisandbox_sleep.py)

**Check Point firmware-tables technique.** Malware reads raw firmware (SMBIOS/ACPI) via GetSystemFirmwareTable / NtQuerySystemInformation and searches it for VM vendor strings. — [Check Point: firmware tables](https://evasions.checkpoint.com/src/Evasions/techniques/firmware-tables.html)

**QEMU/SeaBIOS strings.**
- The 2026 Gen Digital/VUT work found "BOCHS" and "BXPC" in plain text in QEMU's ACPI tables.
- They patched SeaBIOS to rewrite these to OEM-like values, scrub BIOS strings, and XOR-encode strings such as "KVMKVMKVM" so they are not recoverable from memory.
- [VUT Excel@FIT 2026 poster paper](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)

**The same work's ETW direct-syscall tracer.** It flags syscalls whose first user-mode stack frames do not resolve inside ntdll.dll or win32u.dll, because direct syscalls bypass CAPE's user-mode hooks. — [VUT 2026](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)

**Pepper's field-level read filter.**
- For APIs that fill structures (for example GetSystemInfo → SYSTEM_INFO), only reads of the evasion-relevant field (dwNumberOfProcessors) count as evidence.
- Pepper instruments memory reads of those specific field addresses, and drops the watch once the field is overwritten.
- PEB NumberOfProcessors was read by more than 20% of samples and is mostly benign.
- [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)

**Pepper's FP experiment.** Re-running samples with and without mitigation showed:
- GetTickCount (more than 55% of samples) and GetCursorPos (more than 20%) are overwhelmingly benign: 92±1% unchanged.
- GetTickCount is used by clang/MinGW stack-canary init and as a PRNG seed. GetCursorPos is used for pop-up menus and drag-and-drop.
- Disk-size (GetDiskFreeSpace) and memory-size checks are a "grey area": 33% and 26% of samples behaved the same.
- [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)

**MITRE ATT&CK T1497.001** lists the following checks:
- WMI and PowerShell queries, registry queries, MAC addresses, CPU core count, memory and drive size.
- Analysis-related file names, VM services, installed programs, and VM strings in manufacturer/product fields.
- VME-specific instructions, the VMware I/O port, and fan, temperature and audio device checks.

Its detection strategy DET0168 flags a "rapid sequence of system discovery checks". — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)

**Joe Sandbox** uses a hypervisor-based "Function Log" capturing user-mode API calls and system calls. It documents a GetTickCount-around-Sleep check that detects sleep patching. — [Joe Security blog](https://www.joesecurity.org/blog/9048980422564630717)

**Windows syscall numbers vary per build.** Per-build tables are at j00ru (CSV/JSON on GitHub) and hfiref0x SyscallTables (up to Win11 25H2 builds). — [j00ru x64 table](https://j00ru.vexillium.org/syscalls/nt/64/); [j00ru GitHub CSV](https://raw.githubusercontent.com/j00ru/windows-syscalls/master/x64/csv/nt.csv); [hfiref0x](https://www.github.com/hfiref0x/SyscallTables)

### Inferences (implementation in our plugin)

**Syscall capture.** The QEMU plugin syscall callbacks are documented generically. They are driven by the linux-user syscall layer and should not be relied on for system-mode Windows guests; see Gaps.

Instead:
- Match `0F 05` (SYSCALL) at translation where CPL=3 (CS.RPL from `read_register`).
- In an insn-exec callback, read RAX (service number) and args R10, RDX, R8, R9 and [RSP+0x28...].
- Optionally capture the return on the first block executed after SYSRET in the same thread, or on the instruction following SYSCALL.
- Map the number to a name with the j00ru table for the exact guest build. Better, derive it from ntdll's `Nt*` stubs (`mov eax, imm32` at stub+4) via introspection at boot. That is build-proof.
- Check the return address against the ntdll/win32u ranges to flag direct syscalls, mirroring the VUT ETW rule.

**Key services to decode:**
- **NtQuerySystemInformation.** Class 0x4C = SystemFirmwareTableInformation, which is what GetSystemFirmwareTable uses. Decode the SYSTEM_FIRMWARE_TABLE_INFORMATION provider signature ('RSMB' or 'ACPI' or 'FIRM') and record it. Also SystemBasicInformation (0x00; NumberOfProcessors and physical pages), SystemProcessInformation (0x05; process enumeration), and SystemKernelDebuggerInformation.
- **NtOpenKey / NtOpenKeyEx / NtQueryValueKey / NtEnumerateKey.** Read the OBJECT_ATTRIBUTES→UNICODE_STRING path and resolve relative paths via RootDirectory handle → key name.
  - Match a list: `HARDWARE\Description\System` (SystemBiosVersion, VideoBiosVersion, SystemBiosDate), `HARDWARE\DESCRIPTION\System\CentralProcessor\*\ProcessorNameString`, `SYSTEM\CurrentControlSet\Enum\IDE|SCSI`, `SYSTEM\CurrentControlSet\Services\Disk\Enum`, `SOFTWARE\VMware, Inc.\VMware Tools`, `SOFTWARE\Oracle\VirtualBox Guest Additions`, `HARDWARE\ACPI\DSDT\VBOX__` and `BOCHS_`, and `SYSTEM\ControlSet001\Services\VBox*|vm*`.
  - This mirrors the CAPE antivm_* key lists.
- **NtDelayExecution.** Sum the LARGE_INTEGER intervals; negative means relative 100 ns units. Apply CAPE's 250 s / 35 min thresholds.
- **NtWaitForSingleObject / NtWaitForMultipleObjects with timeouts.** These are Pepper's "implicit" stalling.
- **NtQueryPerformanceCounter.**
- **NtUserGetCursorPos / NtUserGetLastInputInfo / NtUserFindWindowEx / NtUserBuildHwndList** (win32k syscalls). These go through win32u.dll, so the win32k table is needed.
- **NtCreateFile / NtQueryAttributesFile on `\\.\VBoxMiniRdrDN`, `\\.\HGFS`, `\\.\vmci`, and VBox/VMware driver paths.** Our existing file-I/O events may already capture these.

**User-mode-only APIs.**
- GetTickCount and GetTickCount64 read KUSER_SHARED_DATA at 0x7FFE0000; there is no syscall.
- To observe them, use an exec callback on kernelbase!GetTickCount* entry. Alternatively, run a mem-read callback filtered to the 0x7FFE0320 (TickCountQuad) and 0x7FFE0008 (InterruptTime) and 0x7FFE0014 (SystemTime) ranges, from red-area PCs only.
- PEB->NumberOfProcessors can be watched via a mem-read on PEB+0xB8 (x64), red-area PCs only (Pepper's field filter). The offset is from general Windows internals knowledge and should be verified against our kernel profile.

**Export-entry breakpoints.**
- At module-load events, parse the PE export directory from guest memory (`read_memory_vaddr`).
- Insert the addresses of a short API list into a hash set.
- In `tb_trans_cb`, register an exec cb on an insn only if its vaddr is in the set (for the current CR3, or system-wide for shared DLL VAs).
- Read the return address at [RSP] to attribute the call to red-area code.
- API list:
  - kernel32/kernelbase: GetSystemFirmwareTable, EnumSystemFirmwareTables, GlobalMemoryStatusEx, GetSystemInfo, GetNativeSystemInfo, GetDiskFreeSpaceExW
  - user32: GetCursorPos, GetLastInputInfo, EnumWindows, FindWindowW
  - CreateToolhelp32Snapshot / Process32NextW
  - IsDebuggerPresent
  - wbemprox / fastprox: IWbemServices::ExecQuery is a vtable call, so string-match the WQL instead; see below.

**WMI.** WMI queries execute in WmiPrvSE.exe via COM/ALPC, so syscall tracing of the sample alone misses them. Two options:
- (a) Watch red-area memory writes and arguments for WQL strings such as "Win32_ComputerSystem", "Win32_BIOS", "Win32_DiskDrive", "MSAcpi_ThermalZoneTemperature", "Win32_Fan", "Win32_CacheMemory" and "Win32_PortConnector". Wide-char scanning applies to memory writes we already emit.
- (b) Introspect WmiPrvSE's process and string-scan its incoming request buffers.

Option (a) is cheap and fits existing write events.

**String-scan of memory writes.**
- Run Aho-Corasick over the sample's writes and decrypted-string buffers for artifact strings: "VMware", "VBox", "QEMU", "BOCHS", "BXPC", "KVMKVMKVM", "TCGTCGTCGTCG", "Virtual HD", "vmtoolsd", "wireshark", "procmon", "x64dbg", "SbieDll", "cuckoo", "sample", "malware".
- This catches deobfuscated check strings before they are compared.
- FP risk: anti-cheat and DRM code, and AV-like software. It should be low-weight unless the string is later used as a syscall argument (for example a registry path) or compared against firmware/CPUID output.

### Gaps
- Whether QEMU system-mode emulation fires `qemu_plugin_register_vcpu_syscall_cb` for x86-64 guest SYSCALL instructions is not stated in the docs. The docs say "every syscall executed by the guest", and the 2025 syscall-filter patches are linux-user. Assume no, and verify. — [QEMU docs](https://www.qemu.org/docs/master/devel/tcg-plugins.html); [filter patch](https://patchew.org/QEMU/20251214141022.173340-1-functioner@sjtu.edu.cn/20251214141022.173340-2-functioner@sjtu.edu.cn)
- The exact NtQuerySystemInformation service number for our Windows 10 build was not retrieved. Use the ntdll-stub derivation.
- The SystemFirmwareTableInformation class value 0x4C is from general Windows internals knowledge, not verified in a cited source this session.
- VMRay's and ANY.RUN's specific evasion-detection rules were not found in public sources within budget.

## 4. Scoring and aggregation into evasion_suspected, and false positives

### Takeaway
Use a two-tier rule:
- **Raise the flag** when either (a) at least one high-specificity check (hypervisor CPUID leaf, VMware port, descriptor-table instruction, firmware-table read, VM-artifact registry key, RDTSC sandwich with compare) originates in red-area code, or (b) a lower-specificity check is followed by an outcome anomaly (section 5).
- **Do not count** CPUID leaf 1, GetTickCount, GetCursorPos and NumberOfProcessors on their own. Pepper measured them as about 92% non-evasive.
- **Record** for every hit: the triggering instruction or API, PC and module, the data compared, and the branch direction taken.

### Cited Findings
- Pepper's two FP-control principles:
  - (1) Real evasion originates from code under the malware's control (red area), not from library code.
  - (2) For structure-returning APIs, only a few fields matter, so watch reads of those fields.
  - [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- **Pepper's FP-estimation methodology.** Run each sample twice, with and without mitigation or fake data for a technique. The technique counts as a false positive if the same techniques and the same externally visible APIs (file writes, registry updates, network connections) occur. Measured "same behaviour" rates:

  | Technique | Same behaviour with mitigation off |
  |---|---|
  | Top-4 (GetTickCount, cpuid_is_hypervisor, GetCursorPos, NumberOfProcessors) | 92±1% |
  | Anti-debug | 4% |
  | RDTSC | 6% |
  | GetDiskFreeSpace | 33% |
  | Memory size | 26% |

  [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- **Benign false-positive sources documented by Pepper:**
  - The MSVC CRT inserts CPUID in program init.
  - clang/MinGW use GetTickCount for stack-canary init.
  - Windows APIs (GetMemoryErrorHandlingCapabilities, GetGamingDeviceModelInformation) execute CPUID internally.
  - CPUID is used for thread-pool sizing and AES-NI detection.
  - GetCursorPos is used for UI.
  - Writes to own PE header (a "potential FP") appeared in 95% of goodware vs under 1% of malware.
  - The gaming industry uses anti-analysis protections in legitimate software.
  - [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- 8.4% of goodware were "evasive" by Pepper's filtered definition, vs 29.6-42.1% of malware. This is an upper bound on the residual FP rate of a pure check-based flag. — [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- Galloro et al. identify techniques "specific to malware" vs shared with legitimate software. These are candidates for high weights. — [U. Twente](https://research.utwente.nl/en/publications/a-systematical-and-longitudinal-study-of-evasive-behaviors-in-win/)
- **CAPE weights.** Severity ranges 1-3. antivm_generic_cpu and antivm_generic_bios are severity 3 on a single hit. Office and Adobe processes are excluded to reduce FPs. — [antivm_generic_cpu.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antivm_generic_cpu.py); [antivm_generic_bios.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antivm_generic_bios.py)
- MITRE DET0168 emphasises a *rapid sequence* of multiple discovery checks rather than single checks. — [MITRE T1497.001](https://attack.mitre.org/techniques/T1497/001/)

### Inferences
- **Proposed tiers** (weights are a design proposal, uncalibrated):
  - **High (flag alone):** hypervisor-leaf CPUID with a vendor-string compare; IN 0x5658 or the 'VMXh' magic; SIDT/SGDT/SLDT/STR/SMSW from user-mode red area; illegal-opcode probe with an exception handler resuming in red area; firmware-table query ('RSMB'/'ACPI') followed by a string compare; registry open of a VM-vendor key (VMware/VBox/BOCHS/QEMU/Xen); a red-area WQL string naming Win32_BIOS / MSAcpi_ThermalZoneTemperature / Win32_Fan.
  - **Medium:** RDTSC sandwich (≤50 insns) feeding CMP+Jcc; generic hardware registry reads (SystemBiosVersion, ProcessorNameString, Enum\IDE|SCSI); cumulative NtDelayExecution ≥250 s; process or window enumeration with analysis-tool names in the compared strings.
  - **Low (only with an outcome anomaly or ≥3 distinct checks within a short instruction window):** CPUID leaf 1 with a bit-31 test; GetTickCount; GetCursorPos/GetLastInputInfo polling; NumberOfProcessors / GlobalMemoryStatusEx / GetDiskFreeSpaceEx reads.
- **Evidence record per signal:** `{signal_id, tier, pid, tid, module+rva of the instruction or return address, red_area: bool, icount, raw inputs (leaf/subleaf, port, registry path, firmware provider, WQL text), raw outputs (register values, returned strings), branch_pc, branch_taken, insns_between_check_and_exit}`.
- **Calibration.** Because our runs are deterministic, the Pepper with/without experiment can be automated. Flip one environment knob (hypervisor bit, tcg-cpuid, SMBIOS strings, core count), rerun, and diff the block trace. A diverging trace upgrades the signal from "suspected" to "confirmed" with the knob as evidence. A non-diverging trace is a measured FP. The variance-before-claiming rule in project memory applies: measure FP rates on a goodware set first.
- **.NET and Java runtimes, games and anti-cheat, DRM (VMProtect/Themida-protected goodware), and installers** will commonly hit low- and medium-tier signals.
  - Red-area attribution excludes runtime DLLs (clr.dll, coreclr.dll, jvm.dll) if those are treated as "library".
  - JIT-generated code is allocated executable memory, which Pepper would count as red area. Treat JIT regions owned by a known runtime module as library.

### Gaps
- No published FP rates were found for hypervisor-leaf CPUID, firmware-table queries or descriptor-table instructions specifically in goodware.
- No 2020-2026 ML-based scoring model for evasion flags with published precision/recall was found within budget.

## 5. Outcome-level behavioural signals

### Takeaway
The strongest practical combination is a check signal followed shortly by process termination, an unhandled exception, an infinite sleep/idle loop, or an absence of "active" behaviour:
- CAPE's 2026 evasive-exit module measures the gap between the triggering check API and the last API call.
- Pepper defines "active" as ≥50 native API calls.
- Bayer et al. found 12.45% of samples terminated without sufficient activity.

### Cited Findings
- **Evasive-exit module (Gen Digital/VUT, 2026).** It compares the timestamp of the API call that triggered an anti-sandbox signature against the sample's last recorded API call. A small delta implies an evasive exit, and the module emits its own verdict.
  - The threshold is per-signature, or derived dynamically from total analysis time.
  - The work produced 34 new and 16 revised CAPEv2 signatures, 40 in total, from 82 simulation samples covering 30 techniques, deployed in Gen Digital's pipeline.
  - Whether it has been merged upstream is unconfirmed.
  - [VUT 2026](https://excel.fit.vutbr.cz/submissions/2026/053/53.pdf)
- **Pepper's definitions.** A sample is "started" with at least one native API call and "active" with at least 50, following Kuechler et al. Code execution plateaus after about 2 minutes. Pepper also notes that an "abrupt termination" when mitigation is disabled is evidence of evasion. — [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- Pepper's related-work section cites Bayer et al.: 12.45% of samples terminated without sufficient activity, which is a possible evasion sign. — [Maffia et al. PDF](https://arxiv.org/pdf/2112.11289)
- CAPE treats long NtDelayExecution as anti-sandbox (thresholds above). Joe Sandbox documents malware checking whether Sleep was shortened by comparing GetTickCount deltas. — [antisandbox_sleep.py](https://raw.githubusercontent.com/CAPESandbox/community/master/modules/signatures/windows/antisandbox_sleep.py); [Joe Security](https://www.joesecurity.org/blog/9048980422564630717)

### Inferences
- **Signals our tracer can compute from existing events:**
  - (a) instructions or blocks executed between the last check signal and process exit (NtTerminateProcess syscall or the process-exit event);
  - (b) whether any file write, registry write, network activity or child process occurred after the check;
  - (c) the exit code (NtTerminateProcess ExitStatus in RDX);
  - (d) an unhandled-exception exit (discon exception to KiUserExceptionDispatcher, then termination with 0xC0000xxx);
  - (e) an "idle" tail, where the last N blocks are a NtDelayExecution / NtWaitFor* loop or a tight spin until timeout.
- **Proposed rule.** Set `evasion_suspected=true` if a high-tier check occurs, or if a medium- or low-tier check is followed within K instructions (for example 1M, calibrated) by (c)/(d) exit with no externally visible side effects. Record `exit_after_check_icount` as evidence.
- **icount caveat.** In deterministic icount mode (shift=2), guest time is a function of instruction count. Sleep-skipping or acceleration, if added, must keep KUSER_SHARED_DATA, RDTSC and QPC consistent. Otherwise Joe-style GetTickCount-vs-Sleep checks will detect us. `qemu_plugin_update_ns` / `request_time_control` exist in the plugin API. — [QEMU docs](https://www.qemu.org/docs/master/devel/tcg-plugins.html)

### Gaps
- No published empirical distribution of "time from check to exit" for evasive vs benign samples was found. The VUT module threshold is configurable, and its default was not given.
- VMRay "evasion" and ANY.RUN detection logic was not documented in sources found. Joe Sandbox's specific behaviour rules are proprietary; only blog-level descriptions were found. — [Joe Security](https://www.joesecurity.org/blog/9048980422564630717)
