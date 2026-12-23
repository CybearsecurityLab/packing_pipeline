# Benign packer labels, November 2026 (final)

**How these were measured**
- Every Type is measured on the quiet guest (`snap_quiet`).
- Both payloads in the consensus pair are neutral (`_portable_` console or GUI tools, no installers).
- All six runs agree, and none ended in a crash.
- No label is inherited. TYPE_0 comes from the dynamic rule in `ops/qemu/dynamic_type0.py`.
- Gate: `/data/determinism/scripts/packers_all_typed.py`.

## Notes

**Inheritance and TYPE_0**
- **exe32pack 1.42:** its committed TYPE_IV was inherited. TYPE_IV is now measured, at 1B on a new pair.
- **astral_pe 1.6.0.0:** TYPE_0 is now dynamic, not source-review. All 6 runs show no write-then-execute and end naturally, and their executed image code matches the original payload: 99.1% for basename (the entry-point stub differs) and 100% for bc.

**alienyze_protector 1.4** (TYPE_I, VM arm)
- Built with the corpus wrapper's settings: Compression=Medium; Debugger, VM and Integrity detection=Terminate.
- The demo build shows a nag box, which the launcher presses OK on (`DISMISS.TXT`, launcher b3ca3251). After that, its Terminate detections stop it in the certified lane.
- In the hardened VM arm it unpacks in all 6 runs.
- With detections off, the certified lane also gives TYPE_I once the nag is dismissed.
- Payloads are neutral GUI tools, because Alienyze rejects console programs.

**New samples.** amber_v2.0, pezor, Themida, both UPX Scramblers, WinUpack, both yoda's tools, nspack and alienyze were re-packed with neutral payloads. The original corpus pools used installers, which contaminated the Type (amber_v2.0's corpus samples were never packed at all), or were too thin.

**Budget-bound packers**
- Hyperion brute-forces a 4,096-key AES space, which needs about 23B instructions, so it is typed at 30B.
- kkrunchy's context-mixing decompressor needs 2B.

**Guest-dependent Types.** armadillo, petite and obsidium each give a consistent Type on one guest, but it changed from the busy guest to the quiet one: armadillo IV→I, petite IV→III, obsidium IV→VI-B. They are reproducible on `snap_quiet`.

**Boundary packers**
- WinUpack (III/IV): 7 of 8 neutral payloads give TYPE_IV, and bc gives TYPE_III.
- Amber 2.0 (II/IV): basename exits at once and under-observes as TYPE_II; payloads that stay alive give TYPE_IV.
- yoda's Crypter 1.3: crash-terminated runs are excluded; every cleanly ending run gives TYPE_II.

**Hyperion payloads checked (2026-12).** Hyperion's fixed work folder could give a sample another program's payload (46 of 271 old files). All 16 files in `benign_packed`, which every hyperion run in the matrix used, were decrypted with `utils/hyperion_check.py` logic and compared with the originals:

| Version | File name | Really holds | sha256 of the traced file |
|---|---|---|---|
| 1.2 | comm | comm | `12719604d8c6…` |
| 1.2 | chmod | **cksum** | `6757b63ef44f…` |
| 2.3.1 | ansi2knr | ansi2knr | `17fd486ab986…` |
| 2.3.1 | basename | basename | `530f09c2cae4…` |

- Both Types stand. Each still rests on two different, intact programs with matching image base and size, and all six runs agree. Only the name `chmod` is wrong for 1.2; read it as `cksum`.
- The July `basename` file that holds the AviSynth+ installer (`d4af9a4737a0…`) was never traced. The traced `basename` was packed on 23 November.
- Also mislabelled but not used for a Type: 1.2 `ansi2knr` (holds basename) and 2.3.1 `chmod` (holds cksum, same file as 2.3.1 `cksum`).
- For comm, cksum and basename, code and data match the archived originals; only import-table bytes differ. No original of `ansi2knr` is archived, so it was identified by a valid checksum, its size and its own option text.

**Payload independence.** Some consensus pairs are two different packed files of the same program, for example `ansi2knr, ansi2knr`. They are separate samples, but less independent evidence than two different programs.

Conditions: 105. TYPE_0 1, TYPE_I 76, TYPE_II 9, TYPE_III 5, TYPE_IV 12, TYPE_VI-B 1, TYPE_VI-F 1.

## Changes against the committed labels (bf728df): 11

| Condition | Committed | Now | Budget | Payloads |
|---|---|---|---|---|
| alienyze_protector_1.4 | TYPE_IV | TYPE_I (VM arm) | 1B | PCI-Z, puttytel |
| amber_v2.0_2.0 | TYPE_I | TYPE_IV | 1B | chmod, bc |
| armadillo_252b2 | TYPE_IV | TYPE_I | 100M | ansi2knr, basename |
| hxor_packer_0.1 | — | TYPE_I | 100M | ansi2knr, ansi2knr |
| hyperion_v1.2_1.2 | — | TYPE_I | 30B | comm, chmod |
| hyperion_v2.3.1_2.3.1 | — | TYPE_I | 30B | ansi2knr, basename |
| molebox_4.6000 | TYPE_VI-F | TYPE_IV | 1B | ansi2knr, ansi2knr |
| nspack_v3.7_3.7 | TYPE_IV | TYPE_III | 100M | cat, chmod |
| obsidium_v1.5.2_1.5.2.11 | TYPE_IV | TYPE_VI-B | 100M | bzip2recover, ansi2knr |
| petite_v2.4_2.4 | TYPE_IV | TYPE_III | 100M | ansi2knr, ansi2knr |
| winupack_0.39 | TYPE_III | TYPE_IV | 100M | cat, chmod |

## All conditions

| Condition | Type | Budget | Payload source | Payloads |
|---|---|---|---|---|
| acprotect_std_Standard__installer | TYPE_IV | 100M | pool (portable) | bzip2recover, cmp |
| alienyze_protector_1.4 | TYPE_I | 1B | VM arm, neutral GUI | PCI-Z, puttytel |
| alushpacker_1.0.0 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| amber_v2.0_2.0 | TYPE_IV | 1B | neutral | chmod, bc |
| amber_v3.0_3.0 | TYPE_II | 100M | pool (portable) | ansi2knr, basename |
| amber_v3.1_3.1 | TYPE_II | 100M | pool (portable) | ansi2knr, ansi2knr |
| armadillo_252b2 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| asm_guard_2.9.4 | TYPE_IV | 100M | pool (portable) | bzip2recover, ansi2knr |
| astral_pe_1.6.0.0 | TYPE_0 | 1B | neutral | basename, bc |
| beroexepacker_1.00.2017.01.27 | TYPE_I | 100M | pool (portable) | basename, basename |
| enigma_protector_v7.80_7.80_build_20250205 | TYPE_II | 100M | pool (portable) | bzip2recover, bc |
| eronona_1.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| exe32pack_1.42 | TYPE_IV | 1B | pool (portable) | basename, basename |
| fsg_v1.3_1.3 | TYPE_I | 100M | neutral | bzip2recover, PuTTY_plink |
| hackupx_1.00 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| hxor_packer_0.1 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| hyperion_v1.2_1.2 | TYPE_I | 30B | pool (portable) | comm, chmod |
| hyperion_v2.3.1_2.3.1 | TYPE_I | 30B | pool (portable) | ansi2knr, basename |
| jdpack_v1.00_1.00 | TYPE_I | 100M | pool (portable) | basename, cmp |
| kkrunchy_v0.23a2_0.23_alpha_2 | TYPE_II | 2B | neutral | chmod, PuTTY_puttygen |
| kkrunchy_v0.23a_0.23_alpha | TYPE_II | 100M | pool (portable) | ansi2knr, basename |
| mew_1.1_SE | TYPE_I | 100M | neutral | cmp, basename |
| molebox_4.6000 | TYPE_IV | 1B | pool (portable) | ansi2knr, ansi2knr |
| mpress_v1.27_1.27 | TYPE_II | 100M | pool (portable) | ansi2knr, basename |
| mpress_v2.19_2.19 | TYPE_II | 100M | pool (portable) | ansi2knr, basename |
| npack_v1.1_1.1.300.2006 | TYPE_I | 100M | pool (portable) | basename, bzip2recover |
| nspack_v3.7_3.7 | TYPE_III | 100M | neutral | cat, chmod |
| obsidium_v1.5.2_1.5.2.11 | TYPE_VI-B | 100M | pool (portable) | bzip2recover, ansi2knr |
| packman_1.0 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| pe_diminisher_0.1 | TYPE_I | 100M | pool (portable) | basename, bzip2recover |
| pelock_v2.40_2.40 | TYPE_IV | 100M | pool (portable) | bison, PuTTY puttygen |
| pepacker_v1.0_1.0 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| petite_v2.2_2.2 | TYPE_III | 100M | pool (portable) | ansi2knr, basename |
| petite_v2.3_2.3 | TYPE_III | 100M | pool (portable) | ansi2knr, basename |
| petite_v2.4_2.4 | TYPE_III | 100M | pool (portable) | ansi2knr, ansi2knr |
| pezor_3.3.0 | TYPE_I | 100M | neutral | basename, bc |
| rlpack_1.21_Basic | TYPE_I | 100M | pool (portable) | basename, bzip2recover |
| shrinker_v3.4_demo_3.4_Demo | TYPE_III | 100M | pool (portable) | bunzip2, bzip2 |
| telock_v0.98_0.98 | TYPE_IV | 100M | pool (portable) | comm, cat |
| themida_v3.2.4.34_3.2.4.34 | TYPE_I | 100M | neutral | basename, bc |
| upack_0.399__Brute | TYPE_IV | 100M | pool (portable) | cmp, chmod |
| upx_scrambler_3.0.4 | TYPE_I | 100M | neutral | basename, bc |
| upx_scrambler_306_unknown | TYPE_I | 100M | neutral | basename, bc |
| upx_scrambler_rc103_unknown | TYPE_I | 100M | pool (portable) | ansi2knr, agrep |
| upx_scrambler_rc1_RC1 | TYPE_I | 100M | pool (portable) | ansi2knr, basename |
| upx_v0.60_0.60 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.61_0.61 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.62_0.62 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.70_0.70 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.71_0.71 | TYPE_I | 100M | pool (portable) | basename, basename |
| upx_v0.72_0.72 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.762b_0.762b | TYPE_I | 100M | pool (portable) | basename, basename |
| upx_v0.763b_0.763b | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.80_0.80 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.81_0.81 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.82_0.82 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.83_0.83 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.84_0.84 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.896b_0.896b | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.90_0.90 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.92_0.92 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.93_0.93 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.94_0.94 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.991_0.991 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.992_0.992 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.993_0.993 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v0.99_0.99 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.00_1.00 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.01_1.01 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.02_1.02 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.03_1.03 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.04_1.04 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.05_1.05 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.06_1.06 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.07_1.07 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.08_1.08 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.20_1.20 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.21_1.21 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v1.22_1.22 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v3.95_3.95 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v3.96_3.96 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.0.0_4.0.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.0.1_4.0.1 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.0.2_4.0.2 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.1.0_4.1.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.2.0_4.2.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.2.1_4.2.1 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.2.2_4.2.2 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.2.3_4.2.3 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v4.2.4_4.2.4 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v5.0.0_5.0.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v5.0.1_5.0.1 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v5.0.2_5.0.2 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v5.1.0_5.1.0 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| upx_v5.1.1_5.1.1 | TYPE_I | 100M | pool (portable) | ansi2knr, ansi2knr |
| winupack_0.39 | TYPE_IV | 100M | neutral | cat, chmod |
| xcomp_0.97 | TYPE_I | 100M | pool (portable) | bzip2recover, bzip2recover |
| yoda_crypter_v1.2_1.2 | TYPE_II | 100M | pool (portable) | basename, bzip2recover |
| yoda_crypter_v1.3_1.3 | TYPE_II | 1B | neutral | basename, comm |
| yoda_protector_v1.01.2_1.01.2 | TYPE_I | 100M | neutral | basename, bc |
| yoda_protector_v1.02_1.02 | TYPE_IV | 100M | pool (portable) | bzip2recover, cmp |
| yoda_protector_v1.03.2_1.03.2 | TYPE_IV | 100M | pool (portable) | basename, bzip2recover |
| yoda_protector_v1.03.3_1.03.3 | TYPE_VI-F | 100M | pool (portable) | ansi2knr, basename |
| yoda_protector_v1.0_1.0 | TYPE_I | 100M | pool (portable) | basename, bzip2recover |
| zprotect_1.4.2.0 | TYPE_IV | 100M | pool (portable) | ansi2knr, basename |
