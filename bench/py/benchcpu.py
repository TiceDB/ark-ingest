# CPU-heavy Python parser for the pythonMode throughput benchmark (bench/RESULTS.md): a per-session parser on
# TCP sessions starting with "GET "/"HTTP"/TLS records hashes every chunk byte by byte in pure Python, and a
# pre-save hook does a fixed amount of work for every session. Module state is read-only (no locks needed).
import arkime
import arkime_session


def fnv(data, h):
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def parser(session, data, length, which):
    arkime_session.set_attr(session, "h", fnv(data[:1024], arkime_session.get_attr(session, "h") or 2166136261))
    return 0


def classify(session, data, length, which):
    arkime_session.register_parser(session, parser)


def pre_save(session, final):
    h = fnv(b"session-%d" % final, 2166136261)
    for _ in range(200):
        h = fnv(b"0123456789abcdef", h)
    if final:
        arkime_session.add_tag(session, "pycpu-%d" % (h & 3))


for m in (b"GET ", b"HTTP", b"\x16\x03"):
    arkime.register_tcp_classifier("benchcpu", 0, m, classify)
arkime.register_pre_save(pre_save)
