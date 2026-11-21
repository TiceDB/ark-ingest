#!/usr/bin/env python3
"""Check ark-ingest --flows --tests output against flowgen.py's truth.json.

  verify.py TRUTH.json TESTS.json KIND      KIND: netflow5 | netflow9 | ipfix | nfcapd | sflow

Every generated flow (merged with its reverse half) must appear as exactly one session with the same
endpoints, protocol, counters and times (sflow: sampled, so counters are only checked for scale).
"""
import json
import sys


def key(src, sport, dst, dport, proto):
    return (src, sport, dst, dport, proto)


def main():
    truth = json.load(open(sys.argv[1]))
    docs = [d['body'] for d in json.load(open(sys.argv[2]))['sessions3']]
    kind = sys.argv[3]
    allf = truth['flows']
    revs = {g['rev_of']: g for g in allf if 'rev_of' in g}
    expected = {}
    for i, f in enumerate(allf):
        if 'rev_of' in f or (kind == 'netflow5' and f['v6']):
            continue
        rev = revs.get(i)
        sp, dp = f['sport'], f['dport']
        if f['proto'] in (1, 58):
            sp = dp = 0
        e = dict(packets=f['packets'], bytes=f['bytes'], rpackets=rev['packets'] if rev else 0,
                 rbytes=rev['bytes'] if rev else 0,
                 first=min(f['first'], rev['first']) if rev else f['first'],
                 last=max(f['last'], rev['last']) if rev else f['last'])
        expected[key(f['src'], sp, f['dst'], dp, f['proto'])] = e
    if kind == 'netflow9':
        for f in truth['netflow9_orphans']:
            expected[key(f['src'], f['sport'], f['dst'], f['dport'], f['proto'])] = dict(
                packets=f['packets'], bytes=f['bytes'], rpackets=0, rbytes=0, first=f['first'], last=f['last'])
    got = {}
    bad = 0
    for d in docs:
        k = key(d['source']['ip'].replace('2001:db8::', '2001:db8::'), d['source']['port'], d['destination']['ip'],
                d['destination']['port'], d['ipProtocol'])
        if k in got:
            print('duplicate session', k)
            bad += 1
        got[k] = d
        assert d['fileId'] == [] and d['packetPos'] == [], 'flow docs carry no packets'
    for k, e in expected.items():
        d = got.get(k)
        if d is None:
            print('missing', k)
            bad += 1
            continue
        s, t = d['source'], d['destination']
        if kind == 'sflow':
            ok = s['packets'] % 100 == 0 and s['packets'] > 0 and (t['packets'] > 0) == (e['rpackets'] > 0)
        else:
            ok = (s['packets'], s['bytes'], t['packets'], t['bytes']) == (e['packets'], e['bytes'], e['rpackets'], e['rbytes'])
            tol = 1000 if kind in ('ipfix',) else 0   # IPFIX template 301 (v6) has second resolution
            ok = ok and abs(d['firstPacket'] - e['first']) <= tol and abs(d['lastPacket'] - e['last']) <= tol
        if not ok:
            print('mismatch', k, 'got', s.get('packets'), s.get('bytes'), t.get('packets'), t.get('bytes'),
                  d['firstPacket'], d['lastPacket'], 'want', e)
            bad += 1
    if kind == 'nfcapd':   # nfcapd drops data that arrives before its template
        for f in truth['netflow9_orphans']:
            got.pop(key(f['src'], f['sport'], f['dst'], f['dport'], f['proto']), None)
    extra = set(got) - set(expected)
    for k in sorted(extra, key=str):
        print('extra', k)
        bad += 1
    print(f'{kind}: expected={len(expected)} got={len(got)} problems={bad}')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
