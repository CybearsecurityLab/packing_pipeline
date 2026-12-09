import re, sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src).read()
def cut_between(start, end_marker, keep_end=False):
    global s
    i = s.index(start); j = s.index(end_marker, i)
    s = s[:i] + (s[j:] if keep_end else s[j + len(end_marker):])
cut_between("typedef struct {\n    const char *site;\n    uint64_t count;\n} IntegritySite;", "static bool resolve_handle_object(", keep_end=True)
cut_between("static void vad_full_scan(", "static MappedFileResult mapped_file_error(", keep_end=True)
cut_between("static MappedFileResult mapped_file_error(", "static MappedFileResult mapped_file_location(", keep_end=True)
s = s.replace("static unsigned int vad_find_reason;\nstatic unsigned int vad_find_depth;\n\n", "")
s = re.sub(r"\n[ \t]*vad_find_reason = \d+;", "", s)
s = re.sub(r"\n[ \t]*vad_find_depth = iteration;", "", s)
s = re.sub(r'''\{\n\s*integrity_diag\("vad_find_failed"[^;]*;\n\s*vad_full_scan\(eprocess, address\);\n\s*return mapped_file_error\("mapped_file_location_1", eprocess, address\);\n\s*\}''', "return MAPPED_FILE_ERROR;", s)
s = re.sub(r'return mapped_file_error\("mapped_file_location_\d+", eprocess, address\);', "return MAPPED_FILE_ERROR;", s)
i = s.index("    if (cached && cached->result == MAPPED_FILE_ERROR) {"); j = s.index("    if (cached) {", i)
s = s[:i] + s[j:]
i = s.index("            uint64_t live_cr3 = 0;"); j = s.index("            mapped_file_failures++;", i)
s = s[:i] + s[j:]
s = re.sub(r'''\n\s*if \(mapped_end_result == MAPPED_FILE_FOUND \|\|\n\s*mapped_end_result == MAPPED_FILE_ERROR\) \{\n\s*integrity_diag\("mapped_file_straddle"[^;]*;\n\s*\}''', "", s)
i = s.index("        for (size_t index = 0; index < integrity_site_count; index++) {"); j = s.index("        }\n", s.index("integrity_sites[index].count);", i)) + len("        }\n")
s = s[:i] + s[j:]
s = re.sub(r"\n[ \t]*integrity_diag\([^;]*\);", "", s)
assert "integrity_" not in s and "vad_full_scan" not in s and "mapped_file_error" not in s and "vad_find_reason" not in s, [m.start() for m in re.finditer("integrity_|vad_full|mapped_file_error|vad_find_reason", s)][:5]
open(dst, "w").write(s)
print("ok")
