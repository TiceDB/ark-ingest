# Memory-budget test plugin: every HTTP/TLS/DNS session gets an unpicklable attribute (a lambda) and a
# 16 KiB payload, so such sessions can be neither spilled nor checkpointed and memory use only grows.
import arkime
import arkime_session


def classify(session, data, length, which):
    if arkime_session.get_attr(session, "pypin.fn") is None:
        arkime_session.set_attr(session, "pypin.fn", lambda: None)
        arkime_session.set_attr(session, "pypin.pad", bytearray(16384))


for pat in (b"GET ", b"POST", b"HTTP", b"\x16\x03"):
    arkime.register_tcp_classifier("pypin", 0, pat, classify)
arkime.register_port_classifier("pypin-dns", 53, arkime.PORT_UDP_DST | arkime.PORT_UDP_SRC, classify)
