#!/usr/bin/env python3
"""Compare ark-ingest's documents for an nfcapd file with nfdump's own reading of the same file.

  verify_nfdump.py NFDUMP.txt TESTS.json

NFDUMP.txt: `TZ=UTC nfdump -r FILE -q -N -o 'fmt:%ts|%te|%pr|%sa|%sp|%da|%dp|%ipkt|%ibyt|%opkt|%obyt|%ra|%flg|%svln'`
(written by make-nfcapd.sh). TESTS.json: `ark-ingest --flows nfcapd --tests -o flowCombine=false -r FILE`
(stderr). Every nfdump record must be exactly one document (multiset equality) with the same start/end
(ms), protocol, endpoints, ports (ICMP: type.code), in/out packets and bytes, exporter, TCP flags and
VLAN.
"""
import collections
import datetime
import json
import sys

FLAGS = {'U': 'urg', 'A': 'ack', 'P': 'psh', 'R': 'rst', 'S': 'syn', 'F': 'fin'}


def ms(s):
    d = datetime.datetime.strptime(s.strip(), '%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=datetime.timezone.utc)
    return int(round(d.timestamp() * 1000))


def from_nfdump(path):
    out = collections.Counter()
    for line in open(path):
        f = [x.strip() for x in line.rstrip('\n').split('|')]
        if len(f) < 14:
            continue
        ts, te, pr, sa, sp, da, dp, ipk, iby, opk, oby, ra, flg, vlan = f[:14]
        pr = int(pr)
        icmp = None
        if pr in (1, 58):
            t, c = dp.split('.')
            icmp, sp, dp = (int(t), int(c)), 0, 0
        flags = tuple(sorted(FLAGS[c] for c in flg if c in FLAGS)) if pr == 6 else ()
        out[(ms(ts), ms(te), pr, sa, int(sp), da, int(dp), icmp, int(ipk), int(iby), int(opk), int(oby), ra, flags,
             int(vlan))] += 1
    return out


def from_docs(path):
    out = collections.Counter()
    for d in json.load(open(path))['sessions3']:
        b = d['body']
        s, t = b['source'], b['destination']
        icmp = (b['icmp']['type'][0], b['icmp']['code'][0]) if 'icmp' in b else None
        tf = b.get('tcpflags', {})
        flags = tuple(sorted(k for k in FLAGS.values() if tf.get(k if k != 'syn' else 'syn', 0)))
        ex = next((x[len('exporter-'):] for x in b['tags'] if x.startswith('exporter-')), '0.0.0.0')
        vlan = b['network'].get('vlan', {}).get('id', [0])[0]
        out[(b['firstPacket'], b['lastPacket'], b['ipProtocol'], s['ip'], s['port'], t['ip'], t['port'], icmp,
             s['packets'], s['bytes'], t['packets'], t['bytes'], ex, flags, vlan)] += 1
    return out


def main():
    want = from_nfdump(sys.argv[1])
    got = from_docs(sys.argv[2])
    missing = want - got
    extra = got - want
    for k in list(missing)[:10]:
        print('nfdump only', k)
    for k in list(extra)[:10]:
        print('ark-ingest only', k)
    bad = sum(missing.values()) + sum(extra.values())
    print(f'{sys.argv[1]}: nfdump={sum(want.values())} ark-ingest={sum(got.values())} problems={bad}')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
