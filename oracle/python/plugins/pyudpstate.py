# Realistic user parser: UDP request/response tracking across packets with set_attr/get_attr.
#
# Claims every UDP session by port (DNS 53, NTP 123, SNMP 161, syslog 514, NetBIOS 137, SSDP 1900, mDNS
# 5353) and by a byte pattern, then keeps per-session state (a dict) across datagrams: datagram count
# per direction, largest datagram, first payload byte values and request/response pairing; the state is
# turned into fields in a save callback. Exercises register_port_classifier with PORT_UDP_* kinds,
# register_udp_classifier, register_parser (plain), get_attr/set_attr with a mutable object,
# register_save, field_get and add_int/add_string by expression and by position.
import arkime
import arkime_session

dgField = arkime.field_define("pyudp.datagrams", "kind:integer;db:pyudp.datagrams")
maxField = arkime.field_define("pyudp.maxlen", "kind:integer;db:pyudp.maxlen")
firstField = arkime.field_define("pyudp.first", "kind:termfield;db:pyudp.first;count:true")
pairField = arkime.field_define("pyudp.pairs", "kind:integer;db:pyudp.pairs")
svcField = arkime.field_define("pyudp.service", "kind:termfield;db:pyudp.service")

SERVICES = {53: "dns", 123: "ntp", 161: "snmp", 514: "syslog", 137: "netbios-ns", 1900: "ssdp", 5353: "mdns"}


def udp_parser(session, data, length, which):
    st = arkime_session.get_attr(session, "pyudp")
    st["n"][which] += 1
    st["max"] = max(st["max"], length)
    if length > 0:
        st["first"].add("%02x" % data[0])
    if which == 0:
        st["outstanding"] += 1
    elif st["outstanding"] > 0:
        st["outstanding"] -= 1
        st["pairs"] += 1
    if st["n"][0] + st["n"][1] >= 50:
        return -1  # seen enough
    return 0


def claim(session, data, length, which, service):
    if arkime_session.get_attr(session, "pyudp") is not None:
        return
    arkime_session.set_attr(session, "pyudp", {"n": [0, 0], "max": 0, "first": set(), "outstanding": 0, "pairs": 0})
    arkime_session.add_string(session, "pyudp.service", service)
    arkime_session.register_parser(session, udp_parser)


def port_classify(session, data, length, which):
    port = arkime_session.get(session, "port.dst")
    sport = arkime_session.get(session, "port.src")
    claim(session, data, length, which, SERVICES.get(port, SERVICES.get(sport, "udp-%s" % port)))


def pattern_classify(session, data, length, which):
    claim(session, data, length, which, "pattern-%02x%02x" % (data[0], data[1]))


def save(session, final):
    st = arkime_session.get_attr(session, "pyudp")
    if st is None:
        return
    arkime_session.add_int(session, dgField, st["n"][0] + st["n"][1])
    arkime_session.add_int(session, str(maxField), st["max"])
    for f in sorted(st["first"]):
        arkime_session.add_string(session, firstField, f)
    arkime_session.add_int(session, arkime.field_get("pyudp.pairs"), st["pairs"])
    if final and st["pairs"] == 0:
        arkime_session.add_tag(session, "pyudp-unanswered")


for port in SERVICES:
    arkime.register_port_classifier("pyudp-%d" % port, port, arkime.PORT_UDP_DST | arkime.PORT_UDP_SRC, port_classify)
arkime.register_udp_classifier("pyudp-pat", 0, b"\x30\x82", pattern_classify)
arkime.register_save(save)
