#!/usr/bin/env python3
"""End-to-end check of ingested data through the UNMODIFIED Arkime viewer.

Exercises the viewer REST API the way the Vue UI does and records per-endpoint
results in a JSON report (see README.md).  Ground truth (which sessions exist)
comes straight from Elasticsearch so a viewer that silently hides data fails.

usage: check.py --viewer http://127.0.0.1:8931 --es http://localhost:9200 \
                --prefix e2ea --out report.json [--node e2e] [--sample 200]
"""
import argparse
import hashlib
import json
import random
import re
import struct
import sys
import time
import urllib.parse

import requests
from requests.auth import HTTPDigestAuth

SESSION_FIELDS = [
    'ipProtocol', 'firstPacket', 'lastPacket', 'source.ip', 'source.port',
    'destination.ip', 'destination.port', 'network.packets', 'network.bytes',
    'totDataBytes', 'node', 'rootId', 'tags', 'protocol',
]
MAX_PACKETS = 200  # UI default for the packets pane


# ----------------------------------------------------------------------------
def parse_pcap(buf):
    """Parse a classic pcap byte string. Returns dict or raises ValueError."""
    if len(buf) < 24:
        raise ValueError(f'pcap too short ({len(buf)} bytes)')
    magic = buf[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        endian = '<'
    elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        endian = '>'
    else:
        raise ValueError(f'bad pcap magic {magic.hex()}')
    nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack(endian + 'HHiIII', buf[4:24])
    off = 24
    data_h = hashlib.sha256()
    ts_h = hashlib.sha256()
    n = 0
    while off < len(buf):
        if off + 16 > len(buf):
            raise ValueError(f'truncated record header at {off}')
        sec, frac, incl, orig = struct.unpack(endian + 'IIII', buf[off:off + 16])
        off += 16
        if incl > 0x4000000 or off + incl > len(buf):
            raise ValueError(f'bad/truncated record (incl_len={incl}) at {off}')
        pkt = buf[off:off + incl]
        off += incl
        usec = frac // 1000 if nano else frac
        data_h.update(struct.pack('<I', incl))
        data_h.update(pkt)
        ts_h.update(struct.pack('<QII', sec, usec, orig))
        n += 1
    return {'packets': n, 'linktype': linktype, 'snaplen': snaplen,
            'payload_sha256': data_h.hexdigest(), 'ts_sha256': ts_h.hexdigest()}


def es_id(viewer_id):
    """Viewer ids look like '3@<index suffix>:<es _id>' (or 'x@<index>:<id>'); strip that to the ES _id."""
    return re.sub(r'^(\d+|x)@[^:]*:', '', viewer_id)  # x@<index>:<id> for queryExtraIndices


def get_path(doc, dotted):
    cur = doc
    for p in dotted.split('.'):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


class Checker:
    def __init__(self, args):
        self.args = args
        self.viewer = args.viewer.rstrip('/')
        self.es = args.es.rstrip('/')
        self.prefix = args.prefix.rstrip('_') + '_'
        self.nodes = [n for n in args.node.split(',') if n]
        self.sessions_index = args.sessions_index or f'{self.prefix}sessions3-*'
        self.http = requests.Session()
        self.http.auth = HTTPDigestAuth(args.user, args.password)
        self.http.headers['User-Agent'] = 'arkime-e2e-check'
        self.viewer_ids = {}  # ES _id -> id as the viewer lists it
        self.report = {'meta': {}, 'global': {}, 'sessions': [], 'summary': {}}

    # -- helpers ------------------------------------------------------------
    def vget(self, path, params=None, **kw):
        return self.http.get(self.viewer + path, params=params, timeout=self.args.timeout, **kw)

    def vpost_json(self, path, params=None, body=None):
        # The UI sends the ARKIME-COOKIE value back as x-arkime-cookie (CSRF token)
        token = self.http.cookies.get('ARKIME-COOKIE')
        if token is None:
            self.vget('/api/sessions', {'date': -1, 'length': 1})
            token = self.http.cookies.get('ARKIME-COOKIE')
        headers = {'x-arkime-cookie': urllib.parse.unquote(token or '')}
        return self.http.post(self.viewer + path, params=params, json=body, headers=headers,
                              timeout=self.args.timeout)

    def record(self, name, fn):
        t0 = time.time()
        try:
            res = fn()
            entry = {'ok': True}
            if res:
                entry.update(res)
            if entry.get('error'):
                entry['ok'] = False
        except Exception as e:  # noqa: BLE001 - every failure is a result
            entry = {'ok': False, 'error': f'{type(e).__name__}: {e}'}
        entry['ms'] = int((time.time() - t0) * 1000)
        self.report['global'][name] = entry
        print(f"  {'PASS' if entry['ok'] else 'FAIL'} {name}" + ('' if entry['ok'] else f" -> {entry['error']}"))
        return entry

    # -- ground truth from ES ----------------------------------------------
    def es_sessions(self):
        idx = self.sessions_index
        requests.post(f'{self.es}/{idx}/_refresh', timeout=60)
        out = []
        body = {'size': 2000, '_source': SESSION_FIELDS + ['packetPos', 'fileId']}
        r = requests.post(f'{self.es}/{idx}/_search?scroll=2m', json=body, timeout=120)
        r.raise_for_status()
        j = r.json()
        while j['hits']['hits']:
            for h in j['hits']['hits']:
                s = h['_source']
                s['id'] = h['_id']
                s['_index'] = h['_index']
                out.append(s)
            r = requests.post(f'{self.es}/_search/scroll', json={'scroll': '2m', 'scroll_id': j['_scroll_id']},
                              timeout=120)
            r.raise_for_status()
            j = r.json()
        requests.delete(f'{self.es}/_search/scroll', json={'scroll_id': j['_scroll_id']}, timeout=30)
        out.sort(key=lambda s: (s.get('firstPacket', 0), s.get('lastPacket', 0), s['id']))
        return out

    def es_files(self):
        r = requests.post(f'{self.es}/{self.prefix}files/_search',
                          json={'size': 10000, 'query': {'match_all': {}}}, timeout=60)
        r.raise_for_status()
        return [h['_source'] for h in r.json()['hits']['hits']]

    # -- global endpoint checks --------------------------------------------
    def check_sessions_list(self, truth, time_range):
        def run(params, label):
            p = {'length': 10000, 'fields': ','.join(SESSION_FIELDS), 'order': 'firstPacket:asc'}
            p.update(params)
            r = self.vget('/api/sessions', p)
            if r.status_code != 200:
                return {'error': f'{label}: HTTP {r.status_code} {r.text[:200]}'}
            j = r.json()
            if j.get('error'):
                return {'error': f"{label}: {j['error']}"}
            ids = {es_id(d['id']) for d in j.get('data', [])}
            for d in j.get('data', []):
                self.viewer_ids[es_id(d['id'])] = d['id']
            want = {s['id'] for s in truth}
            res = {'recordsTotal': j.get('recordsTotal'), 'recordsFiltered': j.get('recordsFiltered'),
                   'returned': len(ids)}
            if ids != want:
                res['error'] = (f'{label}: viewer returned {len(ids)} sessions, ES has {len(want)}; '
                                f'missing={sorted(want - ids)[:5]} extra={sorted(ids - want)[:5]}')
            elif j.get('recordsFiltered') != len(want):
                res['error'] = f"{label}: recordsFiltered {j.get('recordsFiltered')} != {len(want)}"
            return res

        def both():
            a = run({'date': -1}, 'date=-1')
            if a.get('error'):
                return a
            b = run({'startTime': time_range[0], 'stopTime': time_range[1], 'bounding': 'either'},
                    'startTime/stopTime')
            out = {'date_all': a, 'time_range': b, 'startTime': time_range[0], 'stopTime': time_range[1]}
            if b.get('error'):
                out['error'] = b['error']
            return out

        return self.record('sessions_list', both)

    def check_spiview(self, truth):
        def run():
            r = self.vget('/api/spiview', {'date': -1, 'facets': 1,
                                           'spi': 'source.ip,destination.ip,ipProtocol,node,protocol,destination.port,fileand'})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:200]}'}
            j = r.json()
            if j.get('error') or 'spi' not in j:
                return {'error': f"bad response: {str(j)[:200]}"}
            spi = j['spi']
            summary = {}
            for k, v in spi.items():
                summary[k] = sorted([[str(b['key']), b['doc_count']] for b in v.get('buckets', [])])
            res = {'recordsFiltered': j.get('recordsFiltered'), 'spi': summary}
            want = {}
            for s in truth:
                want[str(s['ipProtocol'])] = want.get(str(s['ipProtocol']), 0) + 1
            got = sorted(c for _, c in summary.get('ipProtocol', []))  # facet keys are names (tcp, udp..)
            if j.get('recordsFiltered') != len(truth):
                res['error'] = f"recordsFiltered {j.get('recordsFiltered')} != {len(truth)}"
            elif got != sorted(want.values()):
                res['error'] = f"ipProtocol facet {summary.get('ipProtocol')} != ES {want}"
            elif not all(any(b[0] == n for b in summary.get('node', [])) for n in self.nodes):
                res['error'] = f'node facet missing one of our nodes {self.nodes}'
            return res
        return self.record('spiview', run)

    def check_connections(self, truth):
        def run():
            r = self.vget('/api/connections', {'date': -1, 'srcField': 'source.ip',
                                               'dstField': 'destination.ip', 'length': 10000})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:200]}'}
            j = r.json()
            nodes = sorted(n['id'] for n in j.get('nodes', []))
            links = sorted(f"{nodes_by(j, l['source'])}->{nodes_by(j, l['target'])}" for l in j.get('links', []))
            want_nodes = sorted({s['source']['ip'] for s in truth} | {s['destination']['ip'] for s in truth})
            res = {'nodes': len(nodes), 'links': len(links), 'link_list': links,
                   'recordsFiltered': j.get('recordsFiltered')}
            if nodes != want_nodes:
                res['error'] = f'connection nodes differ from ES ip set ({len(nodes)} vs {len(want_nodes)})'
            return res

        def nodes_by(j, v):
            if isinstance(v, int):
                return j['nodes'][v]['id']
            return v.get('id') if isinstance(v, dict) else v
        return self.record('connections', run)

    def check_unique(self, truth):
        def run():
            out = {}
            for exp in ('ipProtocol', 'destination.port', 'protocols'):
                r = self.vget('/api/unique', {'date': -1, 'exp': exp, 'counts': 1})
                if r.status_code != 200:
                    return {'error': f'{exp}: HTTP {r.status_code} {r.text[:200]}'}
                rows = sorted([ln.rsplit(', ', 1) for ln in r.text.strip().splitlines() if ln.strip()])
                out[exp] = rows
            want = {}
            for s in truth:
                want[str(s['ipProtocol'])] = want.get(str(s['ipProtocol']), 0) + 1
            got = {k: int(c) for k, c in out['ipProtocol']}
            res = {'values': out}
            if got != want:
                res['error'] = f'unique ipProtocol {got} != ES {want}'
            return res
        return self.record('unique', run)

    def check_stats(self):
        def run():
            r = self.vget('/api/stats', {'length': 1000})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:200]}'}
            data = r.json().get('data', [])
            res = {}
            for node in self.nodes:
                mine = [d for d in data if d.get('nodeName') == node]
                if not mine:
                    return {'error': f'node {node} not in /api/stats ({[d.get("nodeName") for d in data]})'}
                d = mine[0]
                key = '' if len(self.nodes) == 1 else f'{node}.'
                res[key + 'totalPackets'] = d.get('totalPackets')
                res[key + 'totalSessions'] = d.get('totalSessions')
                r2 = self.vget('/api/dstats', {'nodeName': node, 'interval': 60, 'name': 'deltaPackets',
                                               'start': 0, 'stop': int(time.time()) + 3600})
                res[key + 'dstats_http'] = r2.status_code
                if r2.status_code != 200:
                    res['error'] = f'/api/dstats {node} HTTP {r2.status_code}'
            return res
        return self.record('stats', run)

    def check_files(self, truth, es_files):
        def run():
            r = self.vget('/api/files', {'length': 10000, 'sortField': 'num', 'desc': 'false'})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:200]}'}
            data = [d for d in r.json().get('data', []) if d.get('node') in self.nodes]
            files = sorted([{'name': d['name'].rsplit('/', 1)[-1], 'packets': d.get('packets'),
                             'sessionsStarted': d.get('sessionsStarted'),
                             'sessionsPresent': d.get('sessionsPresent'),
                             'filesize': d.get('filesize'), 'locked': d.get('locked')} for d in data],
                           key=lambda x: x['name'])
            res = {'count': len(data), 'files': files}
            want_nums = {(s['node'], fid) for s in truth for fid in (s.get('fileId') or [])}
            got_nums = {(d.get('node'), d.get('num')) for d in data}
            if len(data) != len([f for f in es_files if f.get('node') in self.nodes]):
                res['error'] = f'/api/files lists {len(data)} files, ES files index has {len(es_files)}'
            elif not want_nums <= got_nums:
                res['error'] = f'session fileIds not listed: {sorted(want_nums - got_nums)[:10]}'
            return res
        return self.record('files', run)

    def check_absent_nodes(self, absent, time_range):
        """After a per-interface delete: the viewer shows nothing of these nodes, ES holds nothing."""
        def run():
            res = {}
            for node in absent:
                r = self.vget('/api/sessions', {'startTime': time_range[0], 'stopTime': time_range[1],
                                                'bounding': 'either', 'expression': f'node == {node}', 'length': 10})
                j = r.json()
                stats = [d for d in self.vget('/api/stats', {'length': 1000}).json().get('data', [])
                         if d.get('nodeName') == node]
                files = [d for d in self.vget('/api/files', {'length': 10000}).json().get('data', [])
                         if d.get('node') == node]
                q = {'query': {'term': {'node': node}}}
                es_sess = requests.post(f'{self.es}/{self.sessions_index}/_count', json=q, timeout=60).json().get('count')
                es_files = requests.post(f'{self.es}/{self.prefix}files/_count', json=q, timeout=60).json().get('count')
                es_seq = requests.get(f'{self.es}/{self.prefix}sequence/_doc/fn-{node}', timeout=60).json().get('found')
                es_stats = requests.get(f'{self.es}/{self.prefix}stats/_doc/{node}', timeout=60).json().get('found')
                es_dstats = requests.post(f'{self.es}/{self.prefix}dstats/_count',
                                          json={'query': {'term': {'nodeName': node}}}, timeout=60).json().get('count')
                res[node] = got = {'viewer_sessions': j.get('recordsFiltered'), 'viewer_stats': len(stats),
                                   'viewer_files': len(files), 'es_sessions': es_sess, 'es_files': es_files,
                                   'es_sequence': es_seq, 'es_stats': es_stats, 'es_dstats': es_dstats}
                if any(got[k] for k in got):
                    res['error'] = f'node {node} still present: {got}'
            return res
        return self.record('absent_nodes', run)

    def check_fields(self):
        def run():
            r = self.vget('/api/fields', {'array': 'true'})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code}'}
            j = r.json()
            ids = sorted({f.get('exp') for f in j if isinstance(f, dict) and f.get('exp')})
            return {'count': len(ids), 'exps': ids}
        return self.record('fields', run)

    def check_field_search(self, exps):
        """For each field expression: the viewer knows it (/api/fields), ES maps its db field with the type
        its kind needs (ip -> ip, integer -> long), and `exp == v` for its most common value returns exactly
        the sessions holding v in ES."""
        def run():
            fields = {f['exp']: f for f in self.vget('/api/fields', {'array': 'true'}).json()}
            res, errs = {}, []
            for exp in exps:
                f = fields.get(exp)
                if not f:
                    errs.append(f'{exp}: unknown to the viewer')
                    continue
                db = f.get('dbField2') or f.get('dbField')
                m = requests.get(f'{self.es}/{self.sessions_index}/_mapping/field/{db}', timeout=60).json()
                types = {v['mappings'][k]['mapping'][k.split('.')[-1]]['type'] for v in m.values() for k in v['mappings']}
                want_t = {'ip': {'ip'}, 'integer': {'long', 'integer'}}.get(f['type'], {'keyword'})
                if not types or not types <= want_t:
                    errs.append(f'{exp}: ES mapping of {db} is {sorted(types)}, want {sorted(want_t)}')
                body = {'size': 10000, '_source': [db], 'query': {'exists': {'field': db}}}
                docs = requests.post(f'{self.es}/{self.sessions_index}/_search', json=body, timeout=120).json()['hits']['hits']
                counts = {}
                for h in docs:
                    v = get_path(h['_source'], db)
                    for x in set(v if isinstance(v, list) else [v]):
                        counts[x] = counts.get(x, 0) + 1
                if not counts:
                    errs.append(f'{exp}: no values in ES')
                    continue
                val, want = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[0]
                q = f'{exp} == {val}' if f['type'] in ('ip', 'integer') else f'{exp} == "{val}"'
                r = self.vget('/api/sessions', {'date': -1, 'expression': q, 'length': 1})
                got = r.json().get('recordsFiltered') if r.status_code == 200 else None
                res[exp] = {'query': q, 'want': want, 'got': got, 'es_type': sorted(types)}
                if got != want:
                    errs.append(f'{q}: viewer {got} sessions, ES {want}')
            return {'fields': res, 'error': '; '.join(errs) if errs else None}
        return self.record('field_search', run)

    def check_bulk_pcap(self, sample):
        def run():
            got_pk, want_pk, chunks = 0, 0, 0
            h = hashlib.sha256()
            for i in range(0, len(sample), 40):
                part = sample[i:i + 40]
                r = self.vget('/api/sessions/pcap/sessions.pcap',
                              {'date': -1, 'segments': 'no',
                               'ids': ','.join(self.viewer_ids.get(s['id'], s['id']) for s in part)})
                if r.status_code != 200:
                    return {'error': f'HTTP {r.status_code} {r.text[:200]}'}
                p = parse_pcap(r.content)
                got_pk += p['packets']
                want_pk += sum(s['network']['packets'] for s in part)
                h.update(p['payload_sha256'].encode())
                chunks += 1
            res = {'packets': got_pk, 'expected': want_pk, 'chunks': chunks}
            if got_pk != want_pk:
                res['error'] = f'sessions.pcap has {got_pk} packets, sum(network.packets)={want_pk}'
            return res
        return self.record('sessions_pcap', run)

    def check_tags(self, sample):
        tag = f'e2etag{random.randint(0, 1 << 30):x}'
        s0 = sample[0]
        udp = sum(1 for s in self.truth if s['ipProtocol'] == 17)

        def count(expr):
            r = self.vget('/api/sessions', {'date': -1, 'expression': expr, 'length': 1000, 'fields': 'tags'})
            j = r.json()
            return j.get('recordsFiltered'), [d['id'] for d in j.get('data', [])], j

        tag2 = tag + 'q'

        def wait_count(expr, want):
            # The viewer refreshes only <prefix>sessions2*/3* after tagging; indices from
            # queryExtraIndices show the change after their refresh_interval (--tag-wait).
            deadline = time.time() + self.args.tag_wait
            while True:
                n, ids, j = count(expr)
                if n == want or time.time() >= deadline:
                    return n, ids, j
                time.sleep(2)

        def cleanup():
            r = self.vpost_json('/api/sessions/removetags', {'date': -1, 'expression': f'tags == {tag} || tags == {tag2}'},
                                {'tags': f'{tag},{tag2}'})
            return r.status_code

        def run():
            try:
                return run_inner()
            finally:
                cleanup()

        def run_inner():
            res = {}
            # 1) tag a single session by id (Sessions page "tag" action on one row)
            r = self.vpost_json('/api/sessions/addtags', {'date': -1}, {'tags': tag, 'ids': self.viewer_ids.get(s0['id'], s0['id'])})
            j = r.json() if r.headers.get('content-type', '').startswith('application/json') else {}
            if r.status_code != 200 or not j.get('success'):
                return {'error': f'addtags by id: HTTP {r.status_code} {r.text[:200]}'}
            t_tag = time.time()
            n, ids, _ = wait_count(f'tags == {tag}', 1)
            res['by_id'] = n
            res['visible_after_s'] = round(time.time() - t_tag, 1)
            if n != 1 or [es_id(i) for i in ids] != [s0['id']]:
                return {'error': f'tag by id read back {n} sessions {ids[:3]}'}
            vid = self.viewer_ids.get(s0['id'], s0['id'])
            d = self.vget(f"/api/session/{s0['node']}/{urllib.parse.quote(vid, safe='')}/detail")
            if tag not in d.text:
                return {'error': 'tag not shown in session detail'}
            # 2) tag by query (expression), like "tag all matching sessions"
            if udp:
                r = self.vpost_json('/api/sessions/addtags', {'date': -1, 'expression': 'ip.protocol == udp'},
                                    {'tags': tag2})
                if r.status_code != 200 or not r.json().get('success'):
                    return {'error': f'addtags by query: HTTP {r.status_code} {r.text[:200]}'}
                n2, _, _ = wait_count(f'tags == {tag2}', udp)
                res['by_query'] = n2
                if n2 != udp:
                    return {'error': f'tag by query read back {n2}, expected {udp} udp sessions'}
            # 3) clean up so reruns are idempotent
            res['removetags_http'] = cleanup()
            n3, _, _ = wait_count(f'tags == {tag} || tags == {tag2}', 0)
            if n3:
                return {'error': f'removetags left {n3} tagged sessions'}
            return res
        return self.record('tags', run)

    # -- per-session checks -------------------------------------------------
    def check_session(self, s):
        node = s['node']
        vid = self.viewer_ids.get(s['id'], s['id'])  # the UI uses the id from /api/sessions
        qid = urllib.parse.quote(vid, safe='')
        base = f'/api/session/{node}/{qid}'
        ent = {'id': s['id'], 'node': node, 'ipProtocol': s.get('ipProtocol'),
               'firstPacket': s.get('firstPacket'), 'lastPacket': s.get('lastPacket'),
               'src': f"{get_path(s, 'source.ip')}:{get_path(s, 'source.port')}",
               'dst': f"{get_path(s, 'destination.ip')}:{get_path(s, 'destination.port')}",
               'network_packets': get_path(s, 'network.packets'),
               'packetPos_len': len(s.get('packetPos') or []),
               'endpoints': {}}
        eps = ent['endpoints']

        def run(name, fn):
            try:
                res = fn() or {}
            except Exception as e:  # noqa: BLE001
                res = {'error': f'{type(e).__name__}: {e}'}
            res['ok'] = not res.get('error')
            eps[name] = res

        def single():
            r = self.vget(f'/api/session/{qid}', {'date': -1})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code}'}
            j = r.json()
            if get_path(j, 'node') != node:
                return {'error': f'unexpected body {str(j)[:150]}'}
            return {}

        def detail():
            r = self.vget(base + '/detail')
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:150]}'}
            if f'sessionid="{vid}"' not in r.text:
                return {'error': 'detail html lacks sessionid attribute'}
            if 'alert-danger' in r.text:
                return {'error': 'detail html contains alert-danger'}
            return {'bytes': len(r.content)}

        def packets(params):
            def fn():
                r = self.vget(base + '/packets', params)
                if r.status_code != 200:
                    return {'error': f'HTTP {r.status_code} {r.text[:150]}'}
                t = r.text
                if t.startswith('Problem loading packets'):
                    return {'error': t[:200]}
                m = re.search(r'alert-danger.*?<strong>(.*?)</strong>', t, re.S)
                if m:
                    return {'error': 'packets pane error: ' + m.group(1).replace('&nbsp;', ' ').strip()}
                if 'id="textpacket"' not in t:
                    return {'error': 'packets html lacks textpacket block'}
                return {'frames': t.count('class="session-detail-ts"'),
                        'sha256': hashlib.sha256(r.content).hexdigest()}
            return fn

        def pcap():
            r = self.vget(base + '.pcap')
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code} {r.text[:150]}'}
            p = parse_pcap(r.content)
            res = dict(p)
            if p['packets'] != ent['network_packets']:
                res['error'] = f"pcap has {p['packets']} packets, network.packets={ent['network_packets']}"
            return res

        def raw():
            r = self.vget(f'/api/session/raw/{node}/{qid}', {'type': 'src'})
            if r.status_code != 200:
                return {'error': f'HTTP {r.status_code}'}
            return {'bytes': len(r.content), 'sha256': hashlib.sha256(r.content).hexdigest()}

        run('session_json', single)
        run('detail', detail)
        run('packets', packets({'base': 'natural', 'packets': MAX_PACKETS, 'line': 'false',
                                 'ts': 'false', 'gzip': 'false', 'image': 'false'}))
        run('packets_hex', packets({'base': 'hex', 'packets': MAX_PACKETS, 'line': 'true', 'ts': 'true'}))
        run('packets_frames', packets({'base': 'natural', 'packets': MAX_PACKETS, 'showFrames': 'true', 'ts': 'true'}))
        run('pcap', pcap)
        run('raw_src', raw)
        # cross check: frames view shows one entry per packet (up to MAX_PACKETS)
        fr, pc = eps['packets_frames'], eps['pcap']
        if fr['ok'] and pc['ok'] and fr['frames'] != min(pc['packets'], MAX_PACKETS):
            fr['ok'] = False
            fr['error'] = f"frames view shows {fr['frames']} packets, pcap has {pc['packets']}"
        ent['ok'] = all(e['ok'] for e in eps.values())
        return ent

    # -- main ---------------------------------------------------------------
    def run(self):
        a = self.args
        print(f'e2e check: viewer={self.viewer} es={self.es} prefix={self.prefix} node={a.node}')
        truth = self.es_sessions()
        self.truth = truth
        es_files = self.es_files()
        if not truth:
            print('no sessions in ES for this prefix', file=sys.stderr)
        fp = [s['firstPacket'] for s in truth] or [0]
        lp = [s['lastPacket'] for s in truth] or [0]
        time_range = (min(fp) // 1000, max(lp) // 1000 + 1)
        if len(truth) > a.sample:
            step = len(truth) / a.sample
            sample = [truth[int(i * step)] for i in range(a.sample)]
        else:
            sample = list(truth)
        self.report['meta'] = {'viewer': self.viewer, 'es': self.es, 'prefix': self.prefix, 'node': a.node,
                               'generated': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                               'es_sessions': len(truth), 'es_files': len(es_files),
                               'sampled': len(sample), 'time_range': time_range}

        print('global endpoints:')
        self.check_stats()
        self.check_files(truth, es_files)
        self.check_fields()
        self.check_sessions_list(truth, time_range)
        if a.absent_nodes:
            self.check_absent_nodes([n for n in a.absent_nodes.split(',') if n], time_range)
        self.check_spiview(truth)
        self.check_connections(truth)
        self.check_unique(truth)
        if a.field_search:
            self.check_field_search([x for x in a.field_search.split(',') if x])
        if a.global_only:
            sample = []
        if sample:
            self.check_bulk_pcap(sample)
            self.check_tags(sample)

        print(f'per-session endpoints ({len(sample)} sessions):')
        for i, s in enumerate(sample):
            ent = self.check_session(s)
            self.report['sessions'].append(ent)
            if not ent['ok']:
                bad = {k: v.get('error') for k, v in ent['endpoints'].items() if not v['ok']}
                print(f"  FAIL {ent['id']} {bad}")
            if (i + 1) % 25 == 0:
                print(f'  ... {i + 1}/{len(sample)}')

        summ = {}
        for name, e in self.report['global'].items():
            summ[name] = {'pass': int(e['ok']), 'fail': int(not e['ok'])}
        for ent in self.report['sessions']:
            for name, e in ent['endpoints'].items():
                d = summ.setdefault('session.' + name, {'pass': 0, 'fail': 0})
                d['pass' if e['ok'] else 'fail'] += 1
        self.report['summary'] = summ
        self.report['ok'] = bool(truth) and all(v['fail'] == 0 for v in summ.values())
        with open(a.out, 'w') as f:
            json.dump(self.report, f, indent=1, sort_keys=True)
        print('summary:')
        for k, v in summ.items():
            print(f"  {k:24s} pass={v['pass']:4d} fail={v['fail']}")
        print(f"RESULT: {'PASS' if self.report['ok'] else 'FAIL'} -> {a.out}")
        return 0 if self.report['ok'] else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--viewer', required=True)
    ap.add_argument('--es', default='http://localhost:9200')
    ap.add_argument('--prefix', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--node', default='e2e', help='node name(s) the data was written with, comma separated')
    ap.add_argument('--sessions-index', help="ES ground-truth index pattern (default <prefix>_sessions3-*), "
                    "e.g. 'p_g*_sessions3-*' for ark-ingest indexMode=grouped")
    ap.add_argument('--tag-wait', type=float, default=0,
                    help='seconds to wait for tag changes to become searchable (queryExtraIndices indices)')
    ap.add_argument('--absent-nodes', default='', help='comma separated nodes that must be gone (after a delete)')
    ap.add_argument('--user', default='admin')
    ap.add_argument('--password', default='admin')
    ap.add_argument('--sample', type=int, default=200)
    ap.add_argument('--field-search', default='', help='comma separated field expressions to search by value '
                    '(viewer count == ES count, ES mapping type matches the field kind)')
    ap.add_argument('--global-only', action='store_true', help='skip the per-session and pcap checks '
                    '(packet-less documents, e.g. flows)')
    ap.add_argument('--timeout', type=float, default=120)
    args = ap.parse_args()
    random.seed()
    sys.exit(Checker(args).run())


if __name__ == '__main__':
    main()
