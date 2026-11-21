#!/usr/bin/env python3
"""Field-by-field comparison of contrib/netflow2arkime.pl documents (read from ES) with ark-ingest
--flows --tests output for the same export datagrams.

  compare_perl.py ES_URL PERL_PREFIX OURS_TESTS.json

Sessions are matched by (source ip, source port, destination ip, destination port, ipProtocol), after
normalising netflow2arkime.pl's IPv6 text form and ICMP type/code-in-port encoding.
"""
import collections
import ipaddress
import json
import sys
import urllib.request


def es_docs(es, prefix):
    url = f'{es}/{prefix}_sessions3-*/_search?size=10000'
    with urllib.request.urlopen(url) as r:
        return [h['_source'] for h in json.load(r)['hits']['hits']]


def g(d, path):
    """Dotted lookup that accepts both flat dotted keys (perl) and nested objects (ours)."""
    if path in d:
        return d[path]
    cur = d
    for p in path.split('.'):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def norm_ip(s):
    return str(ipaddress.ip_address(s))


def key(d):
    proto = d['ipProtocol']
    sp, dp = g(d, 'source.port'), g(d, 'destination.port')
    if proto in (1, 58):
        sp = dp = 0
    return (norm_ip(g(d, 'source.ip')), sp, norm_ip(g(d, 'destination.ip')), dp, proto)


# (field label, perl path, ours path)
FIELDS = [
    ('firstPacket', 'firstPacket', 'firstPacket'),
    ('lastPacket', 'lastPacket', 'lastPacket'),
    ('length', 'length', 'length'),
    ('node', 'node', 'node'),
    ('segmentCnt', 'segmentCnt', 'segmentCnt'),
    ('src packets', 'srcPackets', 'source.packets'),
    ('src bytes', 'srcBytes', 'source.bytes'),
    ('dst packets', 'dstPackets', 'destination.packets'),
    ('dst bytes', 'dstBytes', 'destination.bytes'),
    ('network.packets', 'network.packets', 'network.packets'),
    ('network.bytes', 'network.bytes', 'network.bytes'),
    ('community id', 'communityId', 'network.community_id'),
    ('protocol', 'protocol', 'protocol'),
    ('tags', 'tags', 'tags'),
    ('fileId', 'fileId', 'fileId'),
    ('packetPos', 'packetPos', 'packetPos'),
    ('tcpflags', 'tcpflags', 'tcpflags'),
]


def main():
    es, prefix, ours_path = sys.argv[1:4]
    perl = {key(d): d for d in es_docs(es, prefix)}
    ours = {key(d['body']): d['body'] for d in json.load(open(ours_path))['sessions3']}
    common = set(perl) & set(ours)
    print(f'{prefix}: perl={len(perl)} ours={len(ours)} matched={len(common)} only_perl={len(set(perl) - set(ours))} only_ours={len(set(ours) - set(perl))}')
    for k in sorted(set(perl) - set(ours), key=str)[:5]:
        print('  only perl:', k)
    for k in sorted(set(ours) - set(perl), key=str)[:5]:
        print('  only ours:', k)
    stats = collections.OrderedDict()
    for label, pp, op in FIELDS:
        same, diff, ex = 0, 0, None
        for k in sorted(common, key=str):
            a, b = g(perl[k], pp), g(ours[k], op)
            if label == 'tcpflags' and a is not None and b is not None:
                b = {x: b.get(x) for x in a}   # ours has more flag keys (ece, cwr, ae)
            if label == 'tags':
                a = sorted(a or [])
                b = sorted(b or [])
            if a == b:
                same += 1
            else:
                diff += 1
                ex = ex or (k, a, b)
        stats[label] = (same, diff)
        line = f'  {label:16s} same={same:4d} diff={diff:4d}'
        if ex:
            line += f'   e.g. {ex[0]}: perl={json.dumps(ex[1])} ours={json.dumps(ex[2])}'
        print(line[:400])
    perl_only = sorted({k for d in perl.values() for k in d} - {f[1] for f in FIELDS} - {'source.ip', 'source.port', 'destination.ip', 'destination.port', 'ipProtocol', 'tagsCnt', 'protocolCnt', 'packetLen'})
    print('  perl-only keys:', perl_only)


if __name__ == '__main__':
    main()
