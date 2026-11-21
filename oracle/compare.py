#!/usr/bin/env python3
"""Compare ark-ingest --tests output with Arkime capture --tests output.

Normalisation follows arkime/tests/tests.pl (fix + sortJson): drop _id, rootId/@timestamp -> "SET",
sort arrays except packetPos/packetLen/cert/dns/dns.answers/vlan.id, numeric sort for
http.statuscode/icmp.type/icmp.code. Sessions are matched by identity
(ipProtocol, firstPacket, endpoints, segment order) rather than position.

Usage:
  compare.py GOLDEN_DIR OURS_DIR [--only name,...] [--show N] [--ignore prefix,...]
Exit status 0 when every session and field matches (after --ignore).
"""
import argparse
import collections
import glob
import json
import os
import sys

NO_SORT = ('packetPos', 'packetLen', 'cert', 'dns')


def sort_obj(parent, obj):
    for key in list(obj.keys()):
        v = obj[key]
        if isinstance(v, dict):
            sort_obj(key, v)
        elif isinstance(v, list):
            if 'dns' in key:
                for d in v:
                    if isinstance(d, dict):
                        sort_obj(key, d)
            if len(v) < 2:
                continue
            if any(k in key for k in NO_SORT):
                continue
            full = parent + '.' + key
            if 'dns.answers' in full or 'vlan.id' in full:
                continue
            if any(k in full for k in ('http.statuscode', 'icmp.type', 'icmp.code')):
                obj[key] = sorted(v)
            elif key == 'zeekintel':
                continue
            else:
                try:
                    obj[key] = sorted(v, key=lambda x: str(x) if not isinstance(x, (dict, list)) else json.dumps(x, sort_keys=True))
                except TypeError:
                    pass


def load(path):
    with open(path, 'rb') as f:
        data = f.read().decode('utf-8', 'replace')
    if not data.strip():
        return []
    j = json.loads(data)
    out = []
    for s in j.get('sessions3', []):
        b = s['body']
        if 'rootId' in b:
            b['rootId'] = 'SET'
        if '@timestamp' in b:
            b['@timestamp'] = 'SET'
        sort_obj('', b)
        out.append({'index': s.get('header', {}).get('index', {}).get('_index'), 'body': b})
    return out


def ident(s):
    b = s['body']
    src = b.get('source', {})
    dst = b.get('destination', {})
    return (b.get('ipProtocol'), b.get('firstPacket'), src.get('ip'), src.get('port'), dst.get('ip'), dst.get('port'))


def flatten(prefix, obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(prefix + '.' + k if prefix else k, v, out)
    else:
        out[prefix] = obj


def group_of(field):
    return field.split('.')[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('golden')
    ap.add_argument('ours')
    ap.add_argument('--only', default='')
    ap.add_argument('--show', type=int, default=0, help='print up to N field diffs per file')
    ap.add_argument('--ignore', default='', help='comma separated field prefixes to ignore')
    ap.add_argument('--json', default='', help='write a machine readable summary here')
    args = ap.parse_args()
    ignore = [p for p in args.ignore.split(',') if p]
    only = set(x for x in args.only.split(',') if x)

    tot = collections.Counter()
    field_match = collections.Counter()
    field_total = collections.Counter()
    extra_fields = collections.Counter()
    per_file = {}
    for gpath in sorted(glob.glob(os.path.join(args.golden, '*.raw'))):
        name = os.path.basename(gpath)[:-4]
        if only and name not in only:
            continue
        opath = os.path.join(args.ours, name + '.raw')
        gold = load(gpath)
        try:
            ours = load(opath) if os.path.exists(opath) else None
        except Exception as e:  # noqa: BLE001
            ours = None
            print(f'{name}: cannot parse our output: {e}')
        tot['golden_sessions'] += len(gold)
        if ours is None:
            tot['missing_files'] += 1
            per_file[name] = {'status': 'missing'}
            continue
        tot['our_sessions'] += len(ours)
        buckets = collections.defaultdict(list)
        for s in ours:
            buckets[ident(s)].append(s)
        diffs = []
        fmatched = 0
        for g in gold:
            cands = buckets.get(ident(g))
            if not cands:
                tot['sessions_missing'] += 1
                diffs.append(('<session missing>', ident(g), None))
                continue
            # Several sessions can share an identity (e.g. non-IP sessions with the same
            # firstPacket); prefer the candidate whose first packetPos matches.
            k = 0
            gp = g['body'].get('packetPos') or [None]
            for ci, c in enumerate(cands):
                if (c['body'].get('packetPos') or [None])[0] == gp[0]:
                    k = ci
                    break
            o = cands.pop(k)
            tot['sessions_matched'] += 1
            gf, of = {}, {}
            flatten('', g['body'], gf)
            flatten('', o['body'], of)
            gf['_index'] = g['index']
            of['_index'] = o['index']
            ok = True
            for k, v in gf.items():
                if any(k.startswith(p) for p in ignore):
                    continue
                field_total[k] += 1
                if of.get(k, '<absent>') == v:
                    field_match[k] += 1
                else:
                    ok = False
                    diffs.append((k, v, of.get(k, '<absent>')))
            for k in of:
                if k not in gf and not any(k.startswith(p) for p in ignore):
                    extra_fields[k] += 1
                    diffs.append((k, '<absent>', of[k]))
                    ok = False
            if ok:
                tot['sessions_identical'] += 1
                fmatched += 1
        for rest in buckets.values():
            for s in rest:
                tot['sessions_extra'] += 1
                diffs.append(('<extra session>', None, ident(s)))
        per_file[name] = {'golden': len(gold), 'ours': len(ours), 'identical': fmatched, 'diffs': len(diffs)}
        if diffs and args.show:
            print(f'== {name}: {len(diffs)} diffs')
            for d in diffs[:args.show]:
                print('   ', d[0], '| arkime:', json.dumps(d[1])[:200], '| ours:', json.dumps(d[2])[:200])

    total_fields = sum(field_total.values())
    matched_fields = sum(field_match.values())
    files_identical = sum(1 for v in per_file.values() if v.get('golden') is not None and v['golden'] == v['identical'] and v['ours'] == v['golden'])
    print('---- summary ----')
    for k in ('golden_sessions', 'our_sessions', 'sessions_matched', 'sessions_identical', 'sessions_missing', 'sessions_extra', 'missing_files'):
        print(f'{k:20} {tot[k]}')
    print(f'{"files_identical":20} {files_identical}/{len(per_file)}')
    if total_fields:
        print(f'{"field_values":20} {matched_fields}/{total_fields} = {100.0 * matched_fields / total_fields:.2f}%')
    groups = collections.defaultdict(lambda: [0, 0])
    for k, t in field_total.items():
        g = groups[group_of(k)]
        g[0] += field_match[k]
        g[1] += t
    worst = sorted(((m / t, g, m, t) for g, (m, t) in groups.items() if m < t))
    if worst:
        print('---- field groups with mismatches (match/total) ----')
        for r, g, m, t in worst[:60]:
            print(f'  {g:28} {m}/{t} ({100 * r:.1f}%)')
    if extra_fields:
        print('---- fields we emit that arkime does not ----')
        for k, c in extra_fields.most_common(30):
            print(f'  {k:40} {c}')
    if args.json:
        with open(args.json, 'w') as f:
            json.dump({'totals': tot, 'fields': [matched_fields, total_fields], 'files_identical': files_identical,
                       'groups': {g: v for g, v in groups.items()}, 'per_file': per_file}, f, indent=1)
    ok = tot['sessions_matched'] == tot['golden_sessions'] and tot['sessions_extra'] == 0 and matched_fields == total_fields and not extra_fields
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
