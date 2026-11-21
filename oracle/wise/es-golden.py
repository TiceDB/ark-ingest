#!/usr/bin/env python3
"""Generate WISE goldens with UPSTREAM capture in ES mode (capture's --tests implies dryRun, which disables
wise.so, so upstream WISE output only exists in ES). For each pcap: ingest into <prefix>_ indices, refresh,
dump the sessions3 docs in --tests JSON shape (index renamed to tests_sessions3-*), delete them by exact
index name.  Usage: es-golden.py CONFIG OUTDIR PCAP... (env ES, PREFIX, ARKIME)"""
import json, os, subprocess, sys, urllib.request

ES = os.environ.get('ES', 'http://127.0.0.1:9200')
PREFIX = os.environ.get('PREFIX', 'arkwiseg')
ARKIME = os.environ.get('ARKIME', '/home/ubuntu/arkime')


def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(ES + path, data=data, method=method, headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(r) as f:
            return json.loads(f.read() or b'{}')
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b'{}')


def session_indices():
    r = urllib.request.urlopen(f'{ES}/_cat/indices/{PREFIX}_sessions3-*?h=index&format=json').read()
    return [x['index'] for x in json.loads(r) if x['index'].startswith(PREFIX + '_sessions3-')]


def main():
    cfg, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    for p in sys.argv[3:]:
        name = os.path.basename(p)[:-5]
        subprocess.run([f'{ARKIME}/capture/capture', '-c', cfg, '-n', 'test', '--flush', '-r', os.path.abspath(p)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        idx = session_indices()
        docs = []
        if idx:
            names = ','.join(idx)
            req('POST', f'/{names}/_refresh')
            r = req('POST', f'/{names}/_search', {'size': 10000, 'sort': [{'firstPacket': 'asc'}]})
            for h in r.get('hits', {}).get('hits', []):
                docs.append({'header': {'index': {'_index': 'tests_' + h['_index'][len(PREFIX) + 1:]}}, 'body': h['_source']})
            for i in idx:
                req('POST', f'/{i}/_delete_by_query?refresh=true', {'query': {'match_all': {}}})
        with open(os.path.join(out, name + '.raw'), 'w') as f:
            json.dump({'sessions3': docs}, f)
        print(name, len(docs), flush=True)


if __name__ == '__main__':
    main()
