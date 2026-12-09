import sys, json, collections
lo, hi = 0x73c00000, 0x74b60000
root_phys = {}
child = {}
with open(sys.argv[1], 'rb') as f:
    for line in f:
        if not line.startswith(b'{"event":"exec"'):
            continue
        e = json.loads(line)
        a = e['address']
        if not (lo <= a < hi) or 'physical_spans' not in e:
            continue
        ph = tuple((s['offset'], s['size'], s['address']) for s in e['physical_spans'])
        if 'file_id' in e:
            for o, sz, p in ph:
                root_phys[p >> 12] = (e['pid'], e['file_id'], (e['file_offset'] + o) - ((p & 0xfff)), e.get('role'))
        else:
            child[(e['pid'], a)] = ph
match = miss = 0; ex = []
for (pid, a), ph in child.items():
    ok = all((p >> 12) in root_phys for _, _, p in ph)
    match += ok; miss += not ok
    if not ok and len(ex) < 5: ex.append((pid, hex(a), ph))
print('child blocks without file_id in range:', len(child), 'phys page known from a file-backed block:', match, 'unknown:', miss)
print('examples unknown', ex)
k = next(iter(child.items()), None)
if k:
    (pid, a), ph = k; p = ph[0][2]
    print('sample', pid, hex(a), 'phys page', hex(p >> 12), '->', root_phys.get(p >> 12))
