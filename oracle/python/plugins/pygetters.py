# Getter fields registered by other parsers (dns.c, certs.c: arkime_field_by_exp_add_internal) read with
# arkime_session.get by name and by position, and arkime_packet.get reader/writer positions in an ethernet callback.
import arkime
import arkime_packet
import arkime_session

outField = arkime.field_define("pyget.out", "kind:termfield;db:pyget.out")
NAMES = ["dns.host", "host.dns", "host.dns.nameserver", "host.dns.mailserver", "dns.puny", "dns.status",
         "dns.opcode", "dns.query.type", "dns.query.class", "dns.query.host", "cert.alt"]
POS = {n: arkime.field_get(n) for n in NAMES}


def ether_cb(batch, packet, data, length):
    # Packet callbacks run in another interpreter than session callbacks in Arkime (reader vs packet
    # thread), so the positions are checked through the callback's result: a hash of them decides whether
    # the packet is processed (a different value on either side changes the session).
    vals = [arkime_packet.get(packet, f) for f in ("readerFilePos", "readerPos", "writerFilePos", "writerFileNum", "pktlen")]
    if (vals[0] // 81 + 7 * vals[1] + 11 * vals[2] + 13 * vals[3] + vals[4]) % 2 == 0:
        return arkime_packet.DONT_PROCESS
    return arkime_packet.run_ethernet_cb(batch, packet, data, 0x0800, "pygetters")


def hook_save(session, final):
    for n in NAMES:
        v = arkime_session.get(session, n)
        if v:
            arkime_session.add_string(session, outField, "%s=%s" % (n, ",".join(sorted(v))))
        p = arkime_session.get(session, str(POS[n]))
        if p != v:
            arkime_session.add_string(session, outField, "%s:pos-mismatch" % n)
    arkime_session.add_string(session, outField, "pos=" + ",".join(str(POS[n]) for n in NAMES))


arkime_packet.set_ethernet_cb(0x88B5, ether_cb)
arkime.register_save(hook_save)
