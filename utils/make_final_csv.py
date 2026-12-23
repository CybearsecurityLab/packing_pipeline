"""
make_final_csv.py

Reads the full verification results CSV produced by pack_verifier.py /
extract_and_verify.py and writes a slim CSV:

    zip_file      — flat zip filename as stored on disk (e.g. malware.exe.zip,
                    malware_1.exe.zip for collisions) — primary lookup key
    sample_file   — original relative path to the PE sample
    packer_label  — named packer (e.g. "upx", "vmprotect") or
                    "unknown" when packed but unidentified, or
                    "" when not packed
    packed        — True / False, or "" when every detector errored

zip_file naming is shared with zip_samples.py:
  • First occurrence of a basename → basename + ".zip"  (e.g. setup.exe.zip)
  • Subsequent collisions          → stem_N + ext + ".zip"  (e.g. setup_1.exe.zip)

This means every row in this CSV maps 1-to-1 to a file in the flat zip directory.

Rules
-----
* packed  = overall_packed == 'yes'   → True
            overall_packed == 'error' → ""  (no verdict, not a negative)
            otherwise                 → False

* packer_label:
    - packed=True  + detected_packer_name non-empty → use the name
    - packed=True  + no detected name              → "unknown"
    - packed=False                                 → "" (empty)

  The name is ONLY used when packed=True.  The source CSV sometimes carries
  a detected_packer_name on packed=False rows (name-extractor artefact).
  Those are silently dropped here.

Usage
-----
    python utils/make_final_csv.py results.csv final.csv
    python utils/make_final_csv.py results.csv         # writes results_final.csv next to input
"""

import argparse
import collections
import csv
import os
import sys


def resolve_zip_names(sample_files) -> list[str]:
    """Return one flat zip filename per sample, in order, never repeating one.

    Uniqueness is case-insensitive because the zips live on NTFS / SMB: two
    rows sharing a name would point one of the labels at the wrong sample.
    """
    counts = collections.Counter()
    used = set()
    names = []
    for sample_file in sample_files:
        basename = os.path.basename(sample_file)
        stem, ext = os.path.splitext(basename)
        while True:
            count = counts[basename]
            counts[basename] += 1
            name = f"{basename}.zip" if count == 0 else f"{stem}_{count}{ext}.zip"
            if name.lower() not in used:
                break
        used.add(name.lower())
        names.append(name)
    return names


def make_final_csv(input_path: str, output_path: str) -> None:
    input_path  = os.path.abspath(input_path)
    output_path = os.path.abspath(output_path)

    if not os.path.exists(input_path):
        print(f"[!] Input not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    packed_count   = 0
    unpacked_count = 0
    unknown_count  = 0
    named_count    = 0
    error_count    = 0

    with open(input_path, newline="", encoding="utf-8") as fin, \
         open(output_path, "w", newline="", encoding="utf-8") as fout:

        rows = list(csv.DictReader(fin))
        zip_names = resolve_zip_names(row.get("file", "") for row in rows)
        writer = csv.DictWriter(
            fout,
            fieldnames=["zip_file", "sample_file", "packer_label", "packed"],
        )
        writer.writeheader()

        for row, zip_file in zip(rows, zip_names):
            sample_file = row.get("file", "")
            verdict     = row.get("overall_packed", "no")
            is_packed   = verdict == "yes"

            if is_packed:
                packed_count += 1
                raw_name = row.get("detected_packer_name", "").strip()
                if raw_name:
                    packer_label = raw_name
                    named_count += 1
                else:
                    packer_label = "unknown"
                    unknown_count += 1
            else:
                packer_label = ""
                if verdict == "error":
                    is_packed = ""
                    error_count += 1
                else:
                    unpacked_count += 1

            writer.writerow({
                "zip_file":     zip_file,
                "sample_file":  sample_file,
                "packer_label": packer_label,
                "packed":       is_packed,
            })

    total = packed_count + unpacked_count + error_count
    print(f"[*] Read   {total:,} rows from {input_path}")
    print(f"[*] Wrote  {total:,} rows to   {output_path}")
    print(f"")
    print(f"    packed=True  : {packed_count:,}")
    print(f"      named      : {named_count:,}")
    print(f"      unknown    : {unknown_count:,}")
    print(f"    packed=False : {unpacked_count:,}")
    print(f"    no verdict   : {error_count:,}")


def main():
    parser = argparse.ArgumentParser(
        description="Produce zip_file / sample_file / packer_label / packed CSV."
    )
    parser.add_argument("input",  help="Path to results.csv from pack_verifier / extract_and_verify")
    parser.add_argument("output", nargs="?", default=None,
                        help="Output path (default: <input_stem>_final.csv beside the input)")
    args = parser.parse_args()

    if args.output:
        output_path = args.output
    else:
        stem, _ = os.path.splitext(os.path.abspath(args.input))
        output_path = stem + "_final.csv"

    make_final_csv(args.input, output_path)


if __name__ == "__main__":
    main()
