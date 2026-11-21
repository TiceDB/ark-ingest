#!/usr/bin/env python3
"""End-to-end tests for ark-spool (crates/spooler).

  spool_test.py ARK_SPOOL PCAP [PCAP...] [--work DIR]

Scenarios (each with a fresh spool directory):
 1. poip-server: a sender connects and streams each PCAP as one PCAP-over-IP connection; small
    --rotate-bytes forces many rotations. The concatenated records of the spooled files must equal the
    input records byte for byte (per connection), every file must be a valid pcap, no .tmp remains.
 2. poip-client: the test is the PCAP-over-IP server (like `tcpdump -w - | nc -l`); same check, with
    time-based rotation (--rotate-secs 1) while the sender pauses mid-stream.
 3. kill -9 mid-stream: published files hold only complete records and are an exact prefix of the
    stream; the leftover .tmp is salvaged on restart (truncated to complete records, published) and
    the union is still an exact prefix.
 4. TZSP and flow UDP: datagrams become records with the expected linktype/payload.
"""
import argparse
import glob
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time


def read_pcap(path):
    with open(path, 'rb') as f:
        data = f.read()
    hdr = data[:24]
    if hdr[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        e = '<'
    elif hdr[:4] in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        e = '>'
    else:
        raise ValueError(f'{path}: bad magic')
    recs, o = [], 24
    while o < len(data):
        if o + 16 > len(data):
            raise ValueError(f'{path}: truncated record header at {o}')
        incl = struct.unpack(e + 'I', data[o + 8:o + 12])[0]
        if o + 16 + incl > len(data):
            raise ValueError(f'{path}: truncated record at {o}')
        recs.append(data[o:o + 16 + incl])
        o += 16 + incl
    return hdr, recs


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Spool:
    def __init__(self, exe, work, args):
        self.log = open(os.path.join(work, 'spool.log'), 'ab')
        self.p = subprocess.Popen([exe, '--dir', os.path.join(work, 'spool'), '--min-free-mb', '1', '--no-fsync'] + args,
                                  stdout=self.log, stderr=self.log)
        time.sleep(0.5)

    def stop(self, sig=signal.SIGTERM):
        self.p.send_signal(sig)
        self.p.wait(timeout=30)


def files_of(work, iface):
    fs = sorted(glob.glob(os.path.join(work, 'spool', iface, '*.pcap')))
    # sort by (conn, seq) from the name IF-<ms>-<conn>-<seq>.pcap
    return sorted(fs, key=lambda p: tuple(int(x) for x in os.path.basename(p)[:-5].split('-')[-2:]))


def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        global FAILED
        FAILED += 1


FAILED = 0


def stream(sock, path, pause_after=None, pause=0.0, chunk=65536):
    with open(path, 'rb') as f:
        data = f.read()
    sent = 0
    while sent < len(data):
        n = sock.send(data[sent:sent + chunk])
        sent += n
        if pause_after and sent >= pause_after:
            time.sleep(pause)
            pause_after = None


def scenario_server(exe, work, pcaps):
    port = free_port()
    sp = Spool(exe, work, ['--input', f'poip-server,eth1,127.0.0.1:{port}', '--rotate-bytes', '4000000', '--rotate-secs', '3600'])
    for p in pcaps:
        s = socket.create_connection(('127.0.0.1', port))
        stream(s, p)
        s.close()
        time.sleep(0.3)   # connections are spooled one after another (conn ids in order)
    time.sleep(1)
    sp.stop()
    fs = files_of(work, 'eth1')
    conns = {}
    for f in fs:
        conns.setdefault(int(os.path.basename(f)[:-5].split('-')[-2]), []).append(f)
    check(len(conns) == len(pcaps), f'server: {len(conns)} connections spooled for {len(pcaps)} senders, {len(fs)} files')
    for (conn, flist), p in zip(sorted(conns.items()), pcaps):
        ih, irecs = read_pcap(p)
        out = []
        for f in flist:
            h, r = read_pcap(f)
            check(h == ih, f'server: {os.path.basename(f)} global header identical to input') if f == flist[0] else None
            out.extend(r)
        check(out == irecs, f'server: conn {conn}: {len(out)} records in {len(flist)} files == {len(irecs)} input records (byte compare) [{os.path.basename(p)}]')
    check(not glob.glob(os.path.join(work, 'spool', 'eth1', '*.tmp')), 'server: no .tmp left after clean stop')


def scenario_client(exe, work, pcap):
    port = free_port()
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('127.0.0.1', port))
    ls.listen(1)
    sp = Spool(exe, work, ['--input', f'poip-client,eth2,127.0.0.1:{port}', '--rotate-secs', '1', '--rotate-mb', '1024'])
    c, _ = ls.accept()
    stream(c, pcap, pause_after=os.path.getsize(pcap) // 2, pause=2.5)   # idle > rotate-secs mid-stream
    c.close()
    ls.close()
    time.sleep(1.5)
    sp.stop()
    fs = files_of(work, 'eth2')
    _, irecs = read_pcap(pcap)
    out = []
    for f in fs:
        out.extend(read_pcap(f)[1])
    check(len(fs) >= 2, f'client: time-based rotation produced {len(fs)} files')
    check(out == irecs, f'client: {len(out)} records == {len(irecs)} input records (byte compare)')


def scenario_kill9(exe, work, pcap):
    port = free_port()
    args = ['--input', f'poip-server,eth3,127.0.0.1:{port}', '--rotate-bytes', '3000000', '--rotate-secs', '3600']
    sp = Spool(exe, work, args)
    s = socket.create_connection(('127.0.0.1', port))
    size = os.path.getsize(pcap)
    with open(pcap, 'rb') as f:
        data = f.read()
    # send ~60% in odd-sized chunks so the kill lands mid-record
    o = 0
    while o < size * 6 // 10:
        o += s.send(data[o:o + 7777])
    time.sleep(0.5)
    sp.p.send_signal(signal.SIGKILL)
    sp.p.wait()
    s.close()
    _, irecs = read_pcap(pcap)
    fs = files_of(work, 'eth3')
    tmps = glob.glob(os.path.join(work, 'spool', 'eth3', '*.tmp'))
    out = []
    ok = True
    for f in fs:
        try:
            out.extend(read_pcap(f)[1])
        except ValueError as e:
            ok = False
            print(e)
    check(ok, f'kill-9: all {len(fs)} published files are complete pcaps')
    check(out == irecs[:len(out)], f'kill-9: published records are an exact prefix ({len(out)} of {len(irecs)})')
    check(len(tmps) == 1, f'kill-9: {len(tmps)} .tmp leftover (in-progress file)')
    # restart: salvage
    sp = Spool(exe, work, args)
    sp.stop()
    tmps = glob.glob(os.path.join(work, 'spool', 'eth3', '*.tmp'))
    fs2 = files_of(work, 'eth3')
    out2 = []
    for f in fs2:
        out2.extend(read_pcap(f)[1])
    check(not tmps, 'kill-9: .tmp salvaged/cleaned on restart')
    check(out2 == irecs[:len(out2)] and len(out2) >= len(out), f'kill-9: after salvage {len(out2)} records, still an exact prefix')


def scenario_udp(exe, work):
    tp, fp = free_port(), free_port()
    sp = Spool(exe, work, ['--input', f'tzsp,tz0,127.0.0.1:{tp}', '--input', f'flow,nf0,127.0.0.1:{fp}', '--rotate-secs', '3600'])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    frames = [bytes(range(14)) + bytes([i]) * (60 + i) for i in range(50)]
    for fr in frames:
        u.sendto(b'\x01\x00\x00\x01' + b'\x00' + b'\x01' + fr, ('127.0.0.1', tp))   # padding tag, END, frame
    dgrams = [struct.pack('!HH', 9, 0) + bytes([i]) * 40 for i in range(20)]
    for d in dgrams:
        u.sendto(d, ('127.0.0.1', fp))
    time.sleep(1)
    sp.stop()
    tz = [r for f in files_of(work, 'tz0') for r in read_pcap(f)[1]]
    check([r[16:] for r in tz] == frames, f'tzsp: {len(tz)} frames written verbatim')
    h, _ = read_pcap(files_of(work, 'tz0')[0])
    check(struct.unpack('<I', h[20:24])[0] == 1, 'tzsp: linktype Ethernet')
    nf = [r for f in files_of(work, 'nf0') for r in read_pcap(f)[1]]
    check([r[16 + 28:] for r in nf] == dgrams, f'flow: {len(nf)} datagrams wrapped in IPv4/UDP (linktype RAW)')
    check(all(struct.unpack('!H', r[16 + 22:16 + 24])[0] == fp for r in nf), 'flow: UDP dst port = listener port')


def scenario_diskfull(exe, work, pcap, smallfs, min_free_mb):
    """Spool dir on a small filesystem: the input must pause (TCP back-pressure) instead of dropping,
    and resume as a consumer moves finished files away."""
    import threading
    port = free_port()
    spool_dir = os.path.join(smallfs, 'spool')
    shutil.rmtree(spool_dir, ignore_errors=True)
    log = open(os.path.join(work, 'spool.log'), 'ab')
    stats = os.path.join(work, 'stats.json')
    p = subprocess.Popen([exe, '--dir', spool_dir, '--min-free-mb', str(min_free_mb), '--no-fsync', '--stats-json', stats,
                          '--input', f'poip-server,eth4,127.0.0.1:{port}', '--rotate-bytes', '3000000'], stdout=log, stderr=log)
    time.sleep(0.5)
    done = threading.Event()

    def send():
        s = socket.create_connection(('127.0.0.1', port))
        stream(s, pcap)
        s.close()
        done.set()

    t = threading.Thread(target=send)
    t.start()
    time.sleep(3)
    stalled = not done.is_set()
    import json
    bp = json.load(open(stats))['poip-server:eth4']['backpressure_waits'] + json.load(open(stats))['poip-server:eth4']['write_retries']
    check(stalled and bp > 0, f'diskfull: sender blocked while disk is full (backpressure_waits+write_retries={bp})')
    moved = os.path.join(work, 'consumed')
    os.makedirs(moved)
    # consumer: move finished files away until everything sent has been spooled
    n_in = len(read_pcap(pcap)[1])
    while True:
        for f in glob.glob(os.path.join(spool_dir, 'eth4', '*.pcap')):
            shutil.move(f, moved)
        time.sleep(0.2)
        try:
            spooled = json.load(open(stats))['poip-server:eth4']['packets']
        except (ValueError, OSError, KeyError):
            spooled = 0
        if done.is_set() and spooled >= n_in:
            p.send_signal(signal.SIGTERM)
            p.wait(timeout=60)
            break
    for f in glob.glob(os.path.join(spool_dir, 'eth4', '*.pcap')):
        shutil.move(f, moved)
    fs = sorted(glob.glob(os.path.join(moved, '*.pcap')), key=lambda q: int(os.path.basename(q)[:-5].split('-')[-1]))
    out = [r for f in fs for r in read_pcap(f)[1]]
    _, irecs = read_pcap(pcap)
    check(out == irecs, f'diskfull: {len(out)} records == {len(irecs)} input records after resuming (byte compare)')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('exe')
    ap.add_argument('pcaps', nargs='+')
    ap.add_argument('--work', default='/tmp/ark-spool-test')
    ap.add_argument('--small-fs', help='a small filesystem (e.g. 20 MiB tmpfs) for the disk-full scenario')
    ap.add_argument('--min-free-mb', type=int, default=4)
    a = ap.parse_args()
    shutil.rmtree(a.work, ignore_errors=True)
    for name, fn in [('server', lambda w: scenario_server(a.exe, w, a.pcaps)),
                     ('client', lambda w: scenario_client(a.exe, w, a.pcaps[0])),
                     ('kill9', lambda w: scenario_kill9(a.exe, w, a.pcaps[0])),
                     ('udp', lambda w: scenario_udp(a.exe, w))] + \
            ([('diskfull', lambda w: scenario_diskfull(a.exe, w, a.pcaps[0], a.small_fs, a.min_free_mb))] if a.small_fs else []):
        w = os.path.join(a.work, name)
        os.makedirs(w)
        t = time.time()
        fn(w)
        print(f'-- {name} done in {time.time() - t:.1f}s')
    print('ALL PASSED' if FAILED == 0 else f'{FAILED} FAILED')
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()
