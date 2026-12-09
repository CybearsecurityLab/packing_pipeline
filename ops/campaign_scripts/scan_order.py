import sys, json
lo, hi = 0x73c00000, 0x74b60000
first_file = {}; first_fail = {}
with open(sys.argv[1], 'rb') as f:
    for line in f:
        if not line.startswith(b'{"event":"exec"'):
            continue
        e = json.loads(line)
        if 'physical_spans' not in e:
            continue
        pages = {(s['address'] + o) >> 12 for s in e['physical_spans'] for o in (0, s['size'] - 1)}
        if 'file_id' in e:
            for p in pages: first_file.setdefault(p, (e['seq'], e['pid'], hex(e['address'])))
        elif lo <= e['address'] < hi:
            for p in pages: first_fail.setdefault(p, (e['seq'], e['pid'], hex(e['address'])))
before = sum(1 for p, v in first_fail.items() if p in first_file and first_file[p][0] < v[0])
print('failing phys pages', len(first_fail), 'recorded before first failure', before)
for p, v in list(first_fail.items())[:5]:
    print(hex(p), 'fail', v, 'file', first_file.get(p))
