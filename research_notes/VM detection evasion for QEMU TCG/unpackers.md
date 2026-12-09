# What open-source Themida/VMProtect unpackers reveal about protector anti-debug/anti-VM checks, OEP markers and VM dispatchers, and the tracer signals and QEMU TCG profile changes that follow

Scope: Magicmida, unlicense, NoVmp, vmpdump, ScyllaHide (including its Themida/VMProtect profiles), HyperHide, VmwareHardenedLoader, qemu-anti-detection, plus one RE write-up of VMProtect 3.6+ (cyber.wtf) and the Oreans changelog. All repositories were cloned and only read; no downloaded code was run. Citations point to the exact commit read:

- Magicmida `d651506423c1` (2026-05-14): `https://github.com/Hendi48/Magicmida/blob/d651506423c1ea08d498f391291a8b9387c72f0b/<file>#L<n>`. Below this is shortened to `MM:<file>:<lines>`.
- unlicense `95c8dc6a4324` (2023-08-14): `https://github.com/ergrelet/unlicense/blob/95c8dc6a4324ff70c04bceda8bd166be6c5f0c73/unlicense/<file>`. Shortened to `UL:<file>:<lines>`.
- ScyllaHide `baa5c8e853ac` (2023-07-30): `https://github.com/x64dbg/ScyllaHide/blob/baa5c8e853ace2bee752631f27fdfe5b271d92f6/<file>`. Shortened to `SH:<file>:<lines>`.
- NoVmp `6c23c9a335f7` (2021-05-05): `https://github.com/can1357/NoVmp/blob/6c23c9a335f70e8d5ed6299668fd802f2314c896/NoVmp/<file>`. Shortened to `NV:<file>:<lines>`.
- vmpdump `386801754de5` (2020-11-04): `https://github.com/0xnobody/vmpdump`. The archercreat/vmpdump URL returns "Repository not found"; 0xnobody/vmpdump is the original VMPDump.
- HyperHide `cbbf364c8358`: `https://github.com/Air14/HyperHide`.
- VmwareHardenedLoader, README at `fdf42504ca52` (the 2018 text that still names VMProtect/Themida): `https://github.com/hzqst/VmwareHardenedLoader/blob/fdf42504ca52edc13ba68f586b46e467e92acb43/README.md`.
- QEMU source used by our det build: `/data/determinism/qemu-det-src` (v11.1.0-rc0, `eca2c16`). Shortened to `QEMU:<file>:<lines>`.

[INF] marks my own inference. Anything without it is stated in the cited source.

---

## 0. Most actionable findings (summary)

1. **Our `--transparent` profile still exposes `TCGTCGTCGTCG`.** In QEMU, CPUID leaf 0x40000000 is gated only by `tcg_enabled() && cpu->expose_tcg` (QEMU:target/i386/cpu.c:9072-9087). The property behind it is `tcg-cpuid`, default true (cpu.c:10819). The hypervisor bit is ORed in separately (cpu.c:8486). So `-cpu X,-hypervisor` clears only CPUID.1:ECX[31]. The comment at `ops/qemu/run_trace.py:667-669` claims it also clears the 0x40000000 vendor leaf; it does not. VMProtect checks "the hypervisor bit and hypervisor vendor" ([cyber.wtf 2023](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)). **Fix: add `,tcg-cpuid=off`.**
2. **Exception telemetry is the missing diagnostic for the Themida crash at about 7,900 BBs.** Both unpackers pass every exception they did not cause back to the target: Magicmida returns `DBG_EXCEPTION_NOT_HANDLED` for unknown codes and only logs "Unsolicited int3" (MM:DebuggerCore.pas:182-214, 457-460). Themida's own handlers rewrite `CONTEXT.Eip` (MM:Themida.pas:985-998). So Themida uses exceptions for control flow, and a crash means one of its expected exceptions was raised differently or not handled. Log the vector and PC of every CPU exception, plus the ExceptionCode/Address at `KiUserExceptionDispatcher` and the `NtTerminateProcess` exit status. That shows whether the crash is a `#UD` (0xC000001D: an instruction that qemu64's CPUID-gated TCG decoder rejects [INF]), an AV, or a breakpoint or single-step that went unhandled.
3. **Themida OEP and phase markers that a syscall-decoding plugin can see** (from Magicmida's state machine):
   - `CloseHandle` called from inside the image.
   - The first write to `ImageBase+0x1000`.
   - `VirtualAlloc`/`ZwAllocateVirtualMemory` from inside the image (the 4th call if compressed, otherwise the 5th: the IAT-building phase).
   - `NtProtectVirtualMemory` whose base is the image base (unlicense uses this to arm OEP detection).
   - The first instruction fetch in the original code section, outside TLS callbacks, is the OEP.
   - The Themida VM is executing when `lock cmpxchg [ebp+ebx+0],ecx` (bytes `F0 0F B1 4C`) or `lock cmpxchg [rbx+rbp],ecx` (bytes `F0 0F B1 0C`) runs.
4. **VMProtect 3.6+ uses its own syscalls and a fresh ntdll.** It reads the build number from the PEB, KUSER_SHARED_DATA and ntdll's version resource. On a known build (19045 is one), it maps a clean ntdll with `NtOpenFile`/`NtCreateSection(SEC_IMAGE_NO_EXECUTE)`/`NtMapViewOfSection`, harvests the `mov eax, N` syscall numbers, and issues `sysenter`/`syscall` itself ([cyber.wtf](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)). The direct-syscall counter we already have plus a "clean ntdll mapping" detector would fingerprint VMProtect's anti-debug and anti-VM phase strongly.
5. **"Virtualization-only" VMProtect can be classified statically and dynamically.** The VMENTER shape is `push imm32; call rel32`, reached by a `jmp/call rel32` from another executable section (NV:main.cpp:169-203; NV:vmprotect/subroutines.cpp:345-381). After that comes a 16-register + flags push and a `movabs` reloc delta, with VIP stepped ±4/8 and rolling-key xors. If you see VMENTER executing, no write-then-execute (W→X), and a high rate of indirect dispatch from a `.vmp0` section, the label is "virtualization without packing". Packing is a separate VMProtect option.

---

## 1. Themida 2.x/3.x anti-debug and anti-VM checks the unpackers must hide

### Cited findings

**What Magicmida hides or patches itself (x86/WoW64 path):**
- `PEB.BeingDebugged` is patched in at process creation (MM:DebuggerCore.pas:314-320).
- `PEB.pShimData` is cleared "to prevent apphelp hooks" (MM:DebuggerCore.pas:331-335). Offsets: `OFFSET_SHIMDATA` is 0x1E8 on x86 and 0x2D8 on x64 (MM:DebuggerCore.pas:298-299). The README warns that compatibility-mode shims break unpacking.
- `NtSetInformationThread(ThreadHideFromDebugger=17)` is intercepted with a hardware breakpoint on `ZwSetInformationThread`. Calls from inside the image are skipped and return `STATUS_SUCCESS` (MM:Themida.pas:144-145, 260-272).
- `NtQueryInformationProcess` with `ProcessDebugPort (7)` is faked to 0 + `STATUS_SUCCESS`. With `ProcessDebugObjectHandle (30)` it is faked to 0 + `STATUS_PORT_NOT_SET (0xC0000353)`. Native x86 does this through a soft breakpoint on `KiFastSystemCall`; WoW64 uses a hardware breakpoint on `ZwQueryInformationProcess` (MM:Themida.pas:146-157, 273-294, 356-383).
- Magicmida uses these built-in patches only when ScyllaHide is absent (MM:Themida.pas:136-158). Themida64 *requires* ScyllaHide ("ScyllaHide is mandatory for Themida64", MM:Themida64.pas:110-120).
- README: "Newer versions of Themida detect hardware breakpoints". That is why ScyllaHide is injected ([Magicmida README](https://github.com/Hendi48/Magicmida/blob/d651506423c1ea08d498f391291a8b9387c72f0b/README.md)).

**The ScyllaHide profile shipped with Magicmida** (`MM:scylla_hide.ini`) enables these:

| Category | Enabled |
|---|---|
| PEB | `PebBeingDebugged`, `PebHeapFlags`, `PebNtGlobalFlag` |
| Nt hooks | `NtGetContextThreadHook` (DR-register hiding), `NtQueryInformationProcessHook`, `NtQuerySystemInformationHook`, `NtSetInformationThreadHook` |
| Window hook | `NtUserGetForegroundWindowHook` |
| Debugger options | `BreakOnTLS=1`, `SkipEPOutsideCode=1`, `X64Fix=1` |
| Window title | `Themida` |

Everything else is off, including the timing hooks, `NtClose`, `KiUserExceptionDispatcher` and `NtContinue`.

**ScyllaHide's general "Themida x86/x64" profile** (SH:ConfigCollection/scylla_hide.ini:106-149) additionally enables:
- `NtCloseHook` (invalid-handle trick),
- `NtCreateThreadExHook` (`THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER=4`),
- `NtUserBuildHwndList`, `NtUserFindWindowEx`, `NtUserQueryWindow` (window enumeration and owner lookup),
- `PebStartupInfo`, `PebOsBuildNumber`.

Timing hooks are again off.

**ScyllaHide documentation** (SH:Documentation/ScyllaHideDocumentation.tex):
- "HeapFlags: Very important option. E.g. Themida checks for heap artifacts and heap flags" (L125). Lines 449ff describe a heap-artifact removal trick that Themida relies on.
- What each hook fakes:
  - ProcessDebugFlags(31), ProcessDebugPort(7), ProcessDebugObjectHandle(30), ProcessBasicInformation(0) (parent PID), ProcessBreakOnTermination(29) and ProcessHandleTracing(32) (L141-160).
  - SystemKernelDebuggerInformation(35) and the process list (L138-140).
  - NtClose with an invalid handle (L207-210).
  - DRx through `NtGetContextThread`/`NtSetContextThread` (L213-215).
  - Exceptions that debuggers swallow: 0x4000001F, 0x40010006, 0x40010007, 0x80000001 (guard page), 0x80000003, 0xC0000025, 0xC0000420 (L219-260).
- The NtQuerySystemInformation hook filters these classes (SH:HookLibrary/HookedFunctions.cpp:51-60):

  | Class group | Classes filtered |
  |---|---|
  | Kernel debugger | KernelDebugger(35), KernelDebuggerInformationEx, KernelDebuggerFlags |
  | Process lists | Process(5), SessionProcess, ExtendedProcess |
  | Handles | Handle, ExtendedHandle |
  | Code integrity | CodeIntegrity, CodeIntegrityUnlock |

  At this commit it does **not** filter SystemFirmwareTableInformation (0x4C).

**HyperHide** (a hypervisor-based anti-anti-debug tool) adds:
- KUSER_SHARED_DATA timing counters are frozen while paused, and `KdDebuggerEnabled` is cleared.
- `KiExceptionDispatch` is hooked to clear DR registers or fake them in the exception context.
- `NtQueryInformationJobObject`, `NtSystemDebugControl`, `NtQuerySystemTime`/`NtQueryPerformanceCounter`, `NtYieldExecution`, `NtContinue`, `NtGetNextProcess` and others are hooked.

Source: [HyperHide README](https://github.com/Air14/HyperHide/blob/cbbf364c8358ce479011139ef2ae1f72d5bceeec/README.md). It does not name Themida; it is listed because it is the broader anti-anti-debug surface.

**Anti-trace in Themida's import wrappers.** Magicmida's import tracer skips "anti-trace" calls to `Sleep` and `lstrlen` that are inserted below the start SP ("cat & mouse game with fake calls", MM:Themida.pas:1397-1405; MM:Themida64.pas:585-593).

**Themida anti-VM.** Neither unpacker handles VM detection. Both assume a real machine or one that is already hardened.
- The Oreans changelog shows years of VMware/VirtualBox/Parallels/Wine work:
  - 3.1.2.0/3.1.4.0: "OPTION_ADVANCED_DETECT_VIRTUAL_ENVIRONMENT_MK1".
  - 3.2.2.0: "OPTION_ADVANCED_DISABLE_PARALLELS_DETECTION".
  - 3.2.3.0: "OPTION_ADVANCED_DONT_RUN_UNDER_WINE".
  - 3.2.4.0: "Added new internal antidebug method".
  - 3.2.6.0: "Improved Anti-Sandbox detection".
  - 2.3.1.0 mentions a customisable "VMware detected" message.
  - 1.8.3.0 mentions an "Exit Silently" option for debugger detection.

  Source: [Oreans Themida What's New](https://www.oreans.com/ThemidaAllWhatsNew.php).
- The 2018 VmwareHardenedLoader README says that patching `SystemFirmwareTable` (removing "VMware", "Virtual", "VMWARE") plus the `.vmx` settings `hypervisor.cpuid.v0=FALSE` and SMBIOS reflectHost gets "VMware guest undetected by VMProtect 3.2, Safengine and Themida (anti-vm feature)". It also lists the VMware MAC OUIs. The driver hooks the FIRM/RSMB/ACPI firmware-table providers ([README@fdf4250](https://github.com/hzqst/VmwareHardenedLoader/blob/fdf42504ca52edc13ba68f586b46e467e92acb43/README.md); current [behavior.md](https://github.com/hzqst/VmwareHardenedLoader/blob/master/docs/en/behavior.md)).
- qemu-anti-detection claims it bypasses Themida and VMProtect by renaming every QEMU/BOCHS/BXPC device and firmware string. Its patch covers `hw/smbios/smbios.c`, `hw/i386/acpi-build.c`, the IDE/SCSI/NVMe model strings, the input-device names and the fw_cfg strings ([README and qemu-11.1.3.patch @c183247](https://github.com/zhaodice/qemu-anti-detection)). Notably it does **not** touch the TCG CPUID leaf; it is a KVM-oriented project.

### Which checks fire under a plain emulator with no debugger

| Check | Under QEMU TCG with no debugger | Notes |
|---|---|---|
| PEB.BeingDebugged / NtGlobalFlag (0x70 mask) / heap Flags & ForceFlags | **No** | These are set only when the process is created under a debugger. [INF] |
| NtQIP DebugPort/DebugObjectHandle/DebugFlags | **No** | |
| NtSIT ThreadHideFromDebugger, NtCreateThreadEx hide flag | **No** | It succeeds normally. It is still a strong *signal* that anti-debug code is present. |
| DR0-3/DR7 through GetThreadContext or an exception CONTEXT | **No** | DRs are 0 unless something sets them. [INF] |
| NtClose(invalid handle) | **No** | It raises `EXCEPTION_INVALID_HANDLE` only when a debugger is attached or handle tracing is on. [INF; ScyllaHide L207] |
| int3 / int 2d / icebp / single-step exception tricks | **Possibly** | The real Windows kernel dispatches them, so the outcome should match bare metal. The CPU-level trap semantics (TF after `popf`, TF combined with `cpuid`/`rdtsc`, `mov ss` shadow) are what TCG must get right. [INF] |
| Window/process enumeration (debugger window titles and classes) | **No** | Our guest runs no debugger or analysis tools, unless the image ships with tools. |
| KUSER_SHARED_DATA.KdDebuggerEnabled, SystemKernelDebuggerInformation | **No** | Provided the guest is booted without /DEBUG. [INF] |
| Timing (rdtsc deltas, KUSER tick counters, QPC) | **Possibly** | With icount, TSC follows guest instructions, so deltas look normal but are perfectly regular. Exception-dispatch timing (a kernel round trip) is the classic debugger test and should look normal under icount. [INF] |
| ntdll hook / code-integrity checks, CRC of own image | **No** | Our tracer does not modify guest memory. It *would* fire if any software breakpoint or patching were introduced. [INF] |
| CPUID hypervisor bit, 0x40000000 vendor, brand string "QEMU Virtual CPU" | **Yes** (VM detection) | `TCGTCGTCGTCG` is still exposed with `-hypervisor`; see §0.1. |
| Firmware tables RSMB/FIRM/ACPI ("QEMU", "BOCHS ", "BXPC", "Standard PC (i440FX") | **Yes** (VM detection) | Default QEMU strings: QEMU:include/hw/acpi/aml-build.h:8-9; qemu-anti-detection patch list. |
| Disk/device/registry strings ("QEMU HARDDISK", PCI vendor 1234/1AF4, VBox/VMware keys) | **Yes** for QEMU strings | |
| CPU model plausibility (AMD family 15 model 107 with SVM, no SSSE3/SSE4) | Possibly (VM detection) | Existing taxonomy.md §CPUID. |

The first eight rows are anti-debug. False positives from a pure emulator should be rare, provided we never inject breakpoints. The last four rows are VM detection proper.

### Inferences
- [INF] A Themida sample that *goes idle* is consistent with the default VM reaction: a "Sorry, this application cannot run under a Virtual Machine" message box, already cited in protectors_and_families.md. With `-display none` that box is invisible and the thread blocks in the win32k message loop. An "exit silently" configuration would instead show `NtTerminateProcess` soon after the checks.

---

## 2. How the unpackers detect protector progress and the OEP

### Cited findings: Magicmida, 32-bit Themida 2.x/3.x (MM:Themida.pas)
1. **Version and layout from the headers** (TMInit, L600-666):
   - "Themida v2 by sections": the last two sections each have VirtualSize 0x1000 (L628-630).
   - Compressed: section 0 VirtualSize differs from SizeOfRawData (L634).
   - The entry point must lie outside section 0, otherwise the file is "not packed" (MM:ThemidaCommon.pas:64-65).
   - "PE Header Antidump": Magicmida overwrites byte 1 of the 3rd section header's name with `'p'` (L638-643). The x64 version does this only if that byte is `'i'` (MM:Themida64.pas:295-303). The rationale is undocumented. [INF] Themida probably validates or derives something from that header byte.
   - TLS callback count is derived from the TLS directory (L645-660).
2. **Stage 1:** a hardware execute breakpoint on `kernel32!CloseHandle`. When it is called from inside the image (return address below the image boundary), the unpacker moves to the next stage (L133-134, 182-194). [INF] Themida's CloseHandle calls are at least partly the invalid-handle anti-debug check, also listed for VMProtect by cyber.wtf.
3. **Stage 2, compressed binaries:** a hardware access breakpoint on `ImageBase+0x1000`, the start of the original code section. The first access is recorded, then the breakpoint is re-armed for writes (L295-304). On a later write:
   - If the Themida "finder" pattern matches, the next breakpoint goes on `ZwAllocateVirtualMemory`.
   - Otherwise the third access to the text base, on a non-"v2-by-sections" binary, makes it "Assume Themida v3" and select the Themida section from the writing EIP (L305-321).
4. **Stage 3:** a hardware breakpoint on `ntdll!ZwAllocateVirtualMemory`. The caller's return address is read through EBP. When the 4th (compressed) or 5th allocation call comes from inside the image, IAT fixing starts. For v3 it instead installs `PAGE_NOACCESS` on the code section (L195-224).
5. **v2 IAT magic:** byte patterns in the Themida section mark the "ImageBase compare" and "magic jumps" that decide whether kernel32/user32/advapi32 imports get wrapped. They are NOP-patched (L705-924), with Themida 1.x variants at L926-963. `VirtualProtect` calls re-arm the code guard (L252-259, 1000-1011).
6. **OEP:** the code section (section 0 VA up to BaseOfData) is set to `PAGE_NOACCESS`. Accesses from outside the guarded range are recorded as call-site writes and single-stepped. An execute fault inside .text that is not a TLS callback is the OEP. A TLS callback is recognised when the return address is in the TM section, arg0 is page-aligned and arg1 ≤ 3; those callbacks are skipped (`ProcessGuardedAccess`, L1021-1106).
7. **Virtualized OEP:** if the OEP is `E9 rel32` pointing at or after the Themida section, "OEP is virtualized" (MM:ThemidaCommon.pas:74-87). If instead the return address on the stack at OEP points into the Themida section (and is not a Themida exception handler), the OEP was "virtualized and stolen". The real MSVC OEP is then recovered by scanning for `call __security_init_cookie; jmp __scrt_common_main_seh` (L1085-1100, 1346-1380). Stolen MSVC6 and MSVC9-DLL prologues are restored from templates (L1243-1344).
8. **Themida v3 imports:** "Import addresses are protected with a simple xor+subtraction scheme… The entire code that does these computations and stores the address is virtualized". Each wrapped IAT slot is single-step traced until it leaves the TM section. The trace stops when the Themida VM is reached, recognised by the first 4 bytes of `lock cmpxchg [ebp+ebx+0], ecx` (`F0 0F B1 4C`) seen between 100 and 5000 steps in (L1133-1142, 1382-1416; MM:ThemidaCommon.pas:364-440). On x64 the marker is `lock cmpxchg [rbx+rbp], ecx` (`F0 0F B1 0C`, MM:Themida64.pas:569-583). ExitProcess is a special case that resolves into a VM function (MM:ThemidaCommon.pas:398-407).
9. **VM anti-dump at a virtualized OEP (v3):** an OEP stub is written that temporarily makes the PE header writable and restores `AddressOfEntryPoint`. The reason: "many anti-dumps use DLL base addresses" and "check various fields in the PE header of kernel32.dll" (MM:AntiDumpFix.pas:8-11, 39-121; README "VM anti-dumps are explicitly not fixed").

### Cited findings: Magicmida, x64 Themida 3.x (MM:Themida64.pas)
- If section 0 is named `.text` ("not encrypted/compressed"), the `PAGE_NOACCESS` guard goes on immediately. Otherwise the stages are (L305-315, 158-202):
  1. A hardware breakpoint on `CloseHandle`; the call comes from inside the image.
  2. A hardware **write** breakpoint on `ImageBase+0x1000`. The writer's RIP selects the Themida section.
  3. A hardware breakpoint on `kernel32!VirtualAlloc`, called from inside the image.
  4. The `PAGE_NOACCESS` guard on the code section.
- The first execute fault in .text is the OEP. A TLS callback instead makes the whole Themida section..image end `PAGE_READWRITE` (no execute) until the next Themida-section hit (L373-470).
- If the last two guarded accesses are reads at consecutive addresses, that is read as Themida "checking out the VM jmp at OEP" (L503-509). [INF] Themida reads the `E9` jump at the OEP before entering it.

### Cited findings: unlicense (Frida, no debugger attached; UL:resources/frida.js)
- Version detection (UL:version_detection.py:8-49):
  - Themida 3.x: a `.themida` or `.winlice` section (".boot" may be absent).
  - Themida 2.x: exactly 2 imports (kernel32/comctl32 `lstrcpy`/`InitCommonControls`), or a section starting with `56 50 53 E8 01 00 00 00 CC 58` or `83 EC 04 50 53 E8 01 00 00 00 CC 58`.
- **OEP arming:** `NtProtectVirtualMemory` is hooked. When `*BaseAddress == module base`, the expected OEP ranges (the text sections) are re-protected `---` and an exception handler is registered (L260-278). Themida thus calls NtProtectVirtualMemory on the image base after unpacking and before OEP. Unlicense re-applies no-access every time, so Themida's own re-protects cannot undo it.
- **OEP:** an access violation with PC inside the text range is the OEP. TLS callbacks are recognised when rcx (or [esp+4]) is the module base and the reason is ≤ 3, and are skipped with `ret`/`ret 0xC`. On 32-bit, execution on a no-access page may show up as a *read* AV at `address==pc` (L92-173, 175-206).
- DLLs: the `RtlActivateActivationContextUnsafeFast` and `LdrLoadDll` hooks (L245-321). .NET: `clr!InitializeFusion` (L305-318).
- IAT: the wrappers are emulated in Unicorn until they reach an export (UL:emulation.py). The IAT is found by scanning data sections and code (UL:winlicense3.py:47-180).
- ANY.RUN notes that for Themida-packed RisePro and Amadey, a breakpoint on the first system DLL load after unpacking (e.g. `kernel.appcore.dll` for Amadey) is a practical "unpacked" point ([ANY.RUN](https://any.run/cybersecurity-blog/vmprotect-themida-malware-analysis/)).

### Inferences: markers for our classifier
- [INF] **"Themida unpack done / near OEP" sequence** in the sample process:
  1. Writes to the original code section (first write at `base+0x1000`).
  2. `NtAllocateVirtualMemory` calls with the user return in the image.
  3. `NtProtectVirtualMemory(ProcessHandle=-1, *Base == ImageBase)`.
  4. First instruction fetch in section 0 (or any non-protector section) that is not a TLS callback.

  The first fetch is the OEP candidate. If the bytes there are `E9` into the protector section, raise `virtualized_oep`. If we never fetch from section 0 but do see the `lock cmpxchg` VM marker, raise `themida_vm_active_no_oep`.
- [INF] Themida 3.x virtualizes the OEP only if the author puts it in a VM macro or MAP entry. Magicmida treats both outcomes as common, so "no fetch from .text" is not by itself proof of failure.

---

## 3. Exception-based tricks and how emulator delivery could differ

### Cited findings
- Magicmida handles only its own access violations (guard), its own int3s and its own DR single-steps. Everything else is passed back with `DBG_EXCEPTION_NOT_HANDLED`, i.e. the target's handlers must see it: "Unsolicited int3" (log only), first-chance unknown codes, and DATATYPE_MISALIGNMENT/CONTROL_C (MM:DebuggerCore.pas:176-216, 457-460). On DR6 it separates BS (bit 14) from B0-B3 (MM:DebuggerCore.pas:359-414).
- Themida exception handlers manipulate the thread CONTEXT. Magicmida recognises them by `mov eax,[ebx+0xB8]` (x86 `CONTEXT.Eip`) near the return address ("Sometimes the 'return' address at OEP is just some exception handler", MM:Themida.pas:985-998). Themida thus uses SEH handlers that read and modify Eip.
- Themida 2.x section stubs start with `call $+6; db 0xCC; pop eax`, an anti-disassembly junk 0xCC that is not executed (UL:version_detection.py:38-49).
- VMProtect:
  - Trap-flag trick: TF is set in the stacked flags, then `popfd`, then `cpuid` to force a VM exit. The handler expects the single-step EIP at the following `nop`; older VirtualBox reported it at the next `push ebx`, fixed in VBox 7.0.4.
  - It checks for "non-zero debug registers in CONTEXT when catching exceptions".
  - It uses Heaven's Gate (`jmp far 0x33:`) in 32-bit processes to run checks in 64-bit mode.

  Source: [cyber.wtf](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/).
- ScyllaHide lists the exceptions debuggers swallow, which protectors raise to detect debuggers (SH:Documentation/ScyllaHideDocumentation.tex:219-260).

### Inferences: ways an emulator's exception delivery could differ
In full-system QEMU the real Windows kernel builds the EXCEPTION_RECORD and CONTEXT, so dispatch is native. Differences can only come from the CPU model and TCG semantics.
- [INF] **#UD from CPUID-gated decoding.**
  - qemu64 advertises only SSE3/CX16 in leaf 1 ECX (QEMU:cpu.c:3546-3563), and TCG raises #UD for instructions of features the model does not advertise. So SSSE3/SSE4.x/POPCNT/AVX/MOVBE/RDRAND code fails, whether it is in the Themida stub, the decompressor or the payload's CRT.
  - Most likely `STATUS_ILLEGAL_INSTRUCTION` (0xC000001D) with no handler, which gives an "unrecovered exception" crash early.
  - `tzcnt`/`lzcnt` run silently as `bsf`/`bsr` when BMI/ABM are absent. That is a silent divergence, not a crash.
  - Test: rerun with `-cpu Skylake-Client,...` or `max`, and record the faulting opcode.
- [INF] **Single-step and trap-flag semantics** (`popf` with TF, then `cpuid`/`rdtsc`/`int`, the `mov ss`/`pop ss` interrupt shadow, `pushf` reading TF, TF across `iret`/`syscall`) must deliver #DB at the same EIP as hardware with correct DR6.BS. These are edge cases a TCG translation-block boundary can get wrong. Micro-test each with the existing `validation_fixture.c` approach before trusting it.
- [INF] Themida's exceptions are not merely debugger probes: its handlers redirect Eip, so they are part of control flow. If any of them is delivered with a different code or Eip, the result is a crash, not a "debugger detected" message.
- [INF] icount timing: exception round trips cost many guest instructions in the kernel, so `rdtsc` deltas around an int3 look like bare metal under icount. Without icount, the plugin slowdown would inflate host-time-based TSC.

---

## 4. VMProtect

### Cited findings
- **Packing is a separate option** from virtualization and mutation. Without "Pack the output file" nothing is decrypted at runtime (vmpsoft manual; see protectors_and_families.md). vmpdump says "VMProtect initialization and unpacking must be complete… at or past the OEP" and that imports are resolved through stubs in `.vmpX` that "resolve the 'obfuscated' thunk… add a fixed constant… dispatched with a ret instruction" ([vmpdump README](https://github.com/0xnobody/vmpdump/blob/386801754de5e65a6b31d5a6549b9d8851d7c983/README.md)).
- **Anti-debug** (VMProtect 3.6+): PEB.BeingDebugged, ProcessDebugPort, ProcessDebugObjectHandle, NtSetInformationThread(ThreadHideFromDebugger), CloseHandle(invalid), DR registers in an exception CONTEXT, Heaven's Gate ([cyber.wtf](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/)).
- **OS build and syscalls:**
  - VMProtect has "built-in syscall tables for the most common Windows builds" and calls the kernel directly with `sysenter`.
  - It reads the build from PEB.OSBuildNumber, KUSER_SHARED_DATA and the ntdll version resource (all four occurrences). ScyllaHide's `PebOsBuildNumber` option and its ntdll version patch (`FAKE_VERSION 1337`) target this (SH:Scylla/VersionPatch.h; SH:InjectorCLI/ApplyHooking.cpp:522-525; doc L127: "VMProtect checks this on newer versions of Windows 10 (2019 onwards)").
  - It maps a fresh ntdll with `NtQueryVirtualMemory`, `NtOpenFile`, `NtCreateSection(SEC_IMAGE_NO_EXECUTE)` and `NtMapViewOfSection`. It reads `mov eax, N` from that mapping, falling back to the regular export if the pattern is absent.

  Source: [cyber.wtf](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/).
- **Anti-VM:**
  - The CPUID hypervisor bit and hypervisor vendor.
  - The trap-flag + `cpuid` VM-exit trick.
  - `NtQuerySystemInformation(SystemFirmwareTableInformation)`:
    - RSMB: BIOS vendor/version, system family, UUID, VBox OEM strings "VBoxVer"/"VBoxRev".
    - FIRM: 128 KiB at physical 0xC0000 and 0xE0000, i.e. option-ROM/BIOS images containing VM strings.
  - `sbiedll.dll`.

  Source: [cyber.wtf](https://cyber.wtf/2023/02/09/defeating-vmprotects-latest-tricks/). The ScyllaHide VMProtect profile enables PEB (incl. OsBuildNumber), NtClose, NtQueryInformationProcess, NtQueryObject, NtSetInformationThread, `RemoveEPBreak=1` and `BreakOnTLS=1`, with "Remove entry point breakpoint… necessary for VMProtect" because it checks for a breakpoint at the PE entry point while running from TLS (SH:ConfigCollection/scylla_hide.ini:3-63; doc L299, L326).
- **Devirtualizer dispatcher identification** (NoVmp, VMProtect x64 3.0-3.5):
  - Discovery: a byte scan of each executable section for `E9 rel32` (mid-function) or `E8 rel32`, whose target lies in a *different* executable section and whose bytes start with `68 imm32` (push) followed at +5 by `E8` (call) (NV:main.cpp:164-203).
  - VMENTER parse: `push imm32` is the encrypted VIP offset. Then 16 GPR pushes plus `pushfq`, ending at `movabs reg, imm` (the reloc delta); `stack.size()==18` is asserted. VSP is the register loaded with `mov r64, rsp`, and VIP is loaded from the stack slot at `18*8` (NV:vmprotect/subroutines.cpp:345-424).
  - Handlers: VIP is advanced with `lea vip,[vip±4]` (direction detected, subroutines.cpp:257-319). Each handler decrypts its operands with a rolling-key `xor` block (NV:vmprotect/rkey.hpp:30-110). The VM switches state at handlers with a self-referencing `lea r64,[X]` (NV:vmprotect/vtil_lifter.cpp:164-176).
  - The `.<vmp>1` section is "the merged VMProtect DLL" (runtime). The `.<vmp>0` section holds the VM code ([NoVmp README](https://github.com/can1357/NoVmp/blob/6c23c9a335f70e8d5ed6299668fd802f2314c896/README.md)).

### Inferences
- [INF] Our VMProtect sample ran 1B instructions with no W→X. That is consistent with (a) virtualization-only (no packing), or (b) packing done before tracing began, if the packer wrote via mapped sections (unlikely). It is also consistent with (c) VM detected and blocked on an invisible message box, although that would idle rather than burn 1B instructions. Distinguish them with: VMENTER hits, indirect-dispatch rate from `.vmp0`, any `NtUser*` message-loop syscalls, and the `NtQuerySystemInformation(0x4C)`/`cpuid 0x40000000` sequence just before the outcome.
- [INF] On build 19045, VMProtect is expected to take the direct-syscall path. So its anti-debug and anti-VM syscalls appear as `syscall`/`sysenter` executed outside ntdll/win32u, which our `evasion_syscalls_direct` already counts, and they bypass any user-mode ntdll-based detection.

---

## 5. New detector signals and profile changes

Origin = an instruction PC in a sample-process image or private memory, not a system DLL, unless stated. Offsets are for Win10 x64 22H2 and WoW64. [INF] Verify each offset against `ops/qemu/win10_profile.h` / ntdll PDB before use.

### 5a. Tracer signals

| # | Watch | Why | False-positive risk |
|---|---|---|---|
| S1 | **CPU exception log**: every `QEMU_PLUGIN_DISCON_EXCEPTION` in the sample process (vector, from-PC, 16 opcode bytes, CR2 for #PF). Also decode the EXCEPTION_RECORD at `ntdll!KiUserExceptionDispatcher` entry: x64 `[rsp+0x4F0]` after the 0x4D0-byte CONTEXT [INF: verify with validation_fixture]; WoW64 32-bit ntdll `[esp]`=PEXCEPTION_RECORD, `[esp+4]`=PCONTEXT | Diagnoses the Themida crash at about 7,900 BBs (#UD vs AV vs BP/SS). Themida's handlers rewrite Eip (§3). Counting int3/#DB/#UD/AV per sample gives an "exception-driven control flow" feature | Low for logging. Benign C++/SEH code raises exceptions too, so use it as a feature, not a verdict |
| S2 | `NtTerminateProcess(h, ExitStatus)` (0x2C in win10_syscalls.h): record ExitStatus; flag `>=0xC0000000` | An unhandled-exception exit carries the exception code (0xC000001D, 0xC0000005, 0x80000003…). Separates "crashed" from "exited silently on detection" (e.g. status 0/1 soon after VM checks) [INF] | Low |
| S3 | `cpuid` with EAX=0x40000000..0x400000FF from a sample origin, and the hypervisor-bit test on the leaf-1 result | VMProtect "hypervisor vendor" check; TCG-specific leaf | Low; benign apps rarely query it. (Already partly covered by `evasion_cpuid_hypervisor`; add the 0x4000xxxx leaf explicitly) |
| S4 | **Trap-flag + cpuid/rdtsc**: `popf`/`popfd`/`popfq`/`iret` that sets TF (bit 8 of the popped value), followed within 1-2 instructions by `cpuid`/`rdtsc`, then a #DB | VMProtect VM-exit trick (cyber.wtf). Also Themida-style single-step probes | Very low |
| S5 | `NtQuerySystemInformation(0x4C)` with the provider decoded ('RSMB'/'FIRM'/'ACPI') and the action (enumerate/get), then a read of the returned buffer from a sample origin | VMProtect RSMB/FIRM check, and the VmwareHardenedLoader evidence for Themida. Already decoded (`evasion_firmware_queries`); add FIRM table IDs 0xC0000/0xE0000 | Low; legitimate licensing/DRM code also reads SMBIOS |
| S6 | **Clean-ntdll mapping**: `NtOpenFile`/`NtCreateFile` on `\??\C:\Windows\System32\ntdll.dll` (or SysWOW64) by the sample, then `NtCreateSection(SectionPageProtection…, AllocationAttributes & 0x11000000 SEC_IMAGE_NO_EXECUTE)`, then `NtMapViewOfSection` | VMProtect syscall-number harvest; also a generic "unhooking" evasion | Low. Some EDR-evasion malware does the same, which is still evasion |
| S7 | `syscall`/`sysenter`/`int 2e` executed outside ntdll/win32u, with the service number | VMProtect direct syscalls; Heaven's Gate (`jmp far 0x33:`/`retf` to CS 0x33 from WoW64) | Low (exists as `evasion_syscalls_direct`). Add a far-transfer-to-0x33 counter for WoW64 samples. That is noisy only for wow64cpu.dll itself, so exclude system origins |
| S8 | Sample-origin reads of PEB+0x2 (BeingDebugged), x64 PEB+0xBC / x86 PEB+0x68 (NtGlobalFlag), x64 PEB+0x120 / x86 PEB+0xAC (OSBuildNumber), heap+0x70/0x74 (x64) or +0x40/+0x44 (x86) Flags/ForceFlags, KUSER 0x7FFE0260 (NtBuildNumber), 0x7FFE02D4 (KdDebuggerEnabled) | The core of the Themida and VMProtect anti-debug list. OSBuildNumber+KUSER+ntdll version resource together = VMProtect syscall-table selection | Medium: the CRT and loader read some of these. Count only reads whose PC is in sample/protector code, and require ≥2 distinct fields |
| S9 | `NtSetInformationThread(class 0x11)` (exists), `NtCreateThreadEx` with `CreateFlags & 4`, `NtClose` on a handle value not in the process's handle table (or one that returns STATUS_INVALID_HANDLE), `NtQueryInformationProcess` 0x7/0x1E/0x1F (exists), `NtGetContextThread` on the current thread (DR read), `NtSetInformationProcess` 0x1D/0x20 | Themida and VMProtect anti-debug checks the unpackers have to hide (ScyllaHide profiles) | Low-medium. ThreadHideFromDebugger is also used by some games/DRM |
| S10 | **Themida VM marker**: an instruction fetch of `F0 0F B1 4C` (x86, `lock cmpxchg [ebp+ebx+0],ecx`) or `F0 0F B1 0C` (x64, `[rbx+rbp]`) at a PC inside a sample section named `.themida`/`.winlice`/unnamed TM section | Magicmida uses this as "trace ran into Themida VM". Gives `themida_vm_executed` | Low when restricted to the protector section. The bytes alone also occur in normal lock-free code |
| S11 | **Themida phase markers**: (i) `CloseHandle` with the return in the image; (ii) the first write to section0+0 (`base+0x1000`); (iii) the Nth `NtAllocateVirtualMemory` with the user return in the image; (iv) `NtProtectVirtualMemory(-1, *Base==ImageBase)`; (v) the first fetch in section 0 outside TLS callbacks (check for a TLS frame: arg0==ImageBase, arg1≤3) | Magicmida/unlicense OEP logic. Gives `reached_oep` plus the OEP RVA. Also `virtualized_oep` when the OEP bytes are `E9` into the protector section | Low for (iv)+(v) on packed binaries. (ii) alone also fires for any self-modifying packer, which is fine since it is generic W→X evidence |
| S12 | **VMProtect VMENTER**: a fetch at a target whose bytes are `68 imm32 E8 rel32`, reached via `E8`/`E9` from a different executable section, followed by ≥16 pushes + `pushfq` and `movabs` | NoVmp discovery rule. Gives `vmp_vm_executed`. Combined with no W→X it means "virtualization-only" | Low |
| S13 | **Dispatcher heuristic** (protector-agnostic): within one non-system section, a small set of PCs ending in `jmp reg`/`push reg; ret`/`ret` to computed targets accounts for >X% of BBs, and the BB size distribution is tiny and uniform | VM interpreter loop (Themida CISC/RISC/FISH/TIGER/LION, VMProtect). Separates "busy in VM" from "busy in payload" | Medium. Interpreters and JITs (Lua, .NET) look similar, so restrict to protector sections |
| S14 | `ret` whose target is an exported API entry, from a stub in a `.vmpN`/TM section | VMProtect and Themida import-wrapper stubs (vmpdump README; Themida fake-API anti-trace) | Low |
| S15 | **Invisible message box**: the sample thread reaches `NtUserCreateWindowEx` for class `#32770` or calls `NtRaiseHardError`, then blocks in `NtUserGetMessage`/`NtUserWaitMessage` with no further sample-origin BBs | The Themida/VMProtect "cannot run under a Virtual Machine" reaction made visible. Gives `vm_detected_dialog` [INF] | Low. Optionally read the window text (UNICODE_STRING arg) for "Virtual Machine"/"debugger" |
| S16 | AppCompat: PEB.pShimData non-null for the sample | Magicmida clears it because shims break Themida | Low; diagnostic only |

### 5b. QEMU TCG profile changes (transparent mode only; the certified qemu64 path is unchanged)

1. **`tcg-cpuid=off`** alongside `-hypervisor` (§0.1, QEMU:cpu.c:9072-9087, 10819), and correct the comment at `ops/qemu/run_trace.py:667-669`.
   - [INF] With `tcg-cpuid=off`, leaf 0x40000000 returns all zeros (limit 0x40000001, cpu.c:8629-8630). Real Intel parts return highest-basic-leaf data there instead, a minor residual tell.
   - FP risk: none for labels in transparent mode.
2. **`model-id=`** set to a real brand string, and a real `vendor`/family/model. Otherwise "QEMU Virtual CPU version" (cpu.c:3562) remains with qemu64.
   - The named Intel model must not advertise features TCG cannot execute.
   - [INF] Pick a model that exposes SSSE3/SSE4.2/POPCNT, which TCG implements, so that unguarded modern code does not hit #UD (§3). This also tests hypothesis S1/#UD for the Themida crash.
3. **SMBIOS:** `-smbios type=0,vendor=…,version=…,date=…`, `-smbios type=1,manufacturer=…,product=…,version=…,serial=…,uuid=…,family=…`, plus `type=2`/`type=3` with non-QEMU strings. This targets the VMProtect RSMB check (cyber.wtf).
   - Default `type=1` product is "Standard PC (i440FX + PIIX, 1996)" [INF: QEMU default].
4. **ACPI OEM IDs:** `-machine pc-i440fx-5.2,x-oem-id=XXXXXX,x-oem-table-id=XXXXXXXX` (QEMU:include/hw/i386/x86.h:102-103). The defaults are "BOCHS " / "BXPC    " (aml-build.h:8-9).
   - [INF] VMProtect's FIRM read of 0xC0000/0xE0000 sees SeaBIOS and the VGA option ROM. SeaBIOS/VGABIOS strings remain unless a rebuilt ROM is used (`-bios`, `romfile=`). cyber.wtf says this "cannot be avoided without modifying… the VM software".
5. **Disk/device model strings:** set `-device ide-hd,model=…,serial=…` (avoids "QEMU HARDDISK") and a non-QEMU NIC MAC/vendor. For the full list see qemu-anti-detection's patched files. Changing these is a guest-image and backend identity change, so it needs re-certification.
6. **Keep icount.** [INF] It makes exception-round-trip and rdtsc deltas look natural (§3). Do not add host-time leaks.
7. **Never introduce guest-visible breakpoints or patches** (no int3, no DR use, no ntdll edits). Themida's hardware-breakpoint, CRC and code-integrity checks then stay silent. ScyllaHide-style hiding is unnecessary because no debugger exists.

### Gaps
- No public source enumerates Themida 3.x's concrete VM checks (CPUID leaves, firmware providers, registry keys). The IEEE Access 2021 paper "Bypassing Anti-Analysis of Commercial Protector Methods Using DBI Tools" (DOI 10.1109/ACCESS.2020.3048848) reportedly covers registry/disk strings and CPU checks, but the full text was not retrievable (ResearchGate 403, IEEE 418).
- No source documents TCG behaviour for TF+`cpuid`, `mov ss` shadow #DB suppression, or int 2d EIP adjustment. These need micro-tests.
- The x64 `KiUserExceptionDispatcher` stack offset (0x4F0) and the TLS-frame heuristic are from memory and need verifying in our guest.
