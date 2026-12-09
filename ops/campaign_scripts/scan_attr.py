import sys, json, collections
lo, hi = 0x74a50000, 0x74b53000
tid_ranges = collections.defaultdict(collections.Counter)
fail_tids = collections.Counter(); first = {}
with open(sys.argv[1], 'rb') as f:
    for line in f:
        if not line.startswith(b'{"event":"exec"'):
            continue
        e = json.loads(line)
        a = e['address']; k = (e['pid'], e['tid'])
        tid_ranges[k][a >> 20] += 1
        if lo <= a < hi and 'file_id' not in e:
            fail_tids[k] += 1
            first.setdefault(k, e['seq'])
print('failing (pid,tid):', dict(fail_tids), 'first seq', first)
for k in fail_tids:
    print(k, 'regions(MB):', [(hex(r << 20), c) for r, c in tid_ranges[k].most_common(12)])
roots = [k for k in tid_ranges if k[0] != 4412]
for k in sorted(roots)[:6]:
    print('other', k, [(hex(r << 20), c) for r, c in tid_ranges[k].most_common(6)])
