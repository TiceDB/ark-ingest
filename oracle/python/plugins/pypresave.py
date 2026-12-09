# Realistic user hook: a pre_save callback that reads core getter fields with get() and tags/annotates
# sessions (no classifier - runs for every session, like Arkime's own tests/plugins/pythontest.py).
# Exercises get() of every internal getter field (ip.*, port.*, tcpflags.*, tcp.synSet, packets.*,
# databytes.*, communityId, dst.ip:port), get() of regular fields (protocol list), get() by position via
# field_get, incref/decref, and the module constants.
import arkime
import arkime_session

summaryField = arkime.field_define("pyhook.summary", "kind:termfield;db:pyhook.summary")
ratioField = arkime.field_define("pyhook.ratio", "kind:integer;db:pyhook.ratio")
cidField = arkime.field_define("pyhook.cid", "kind:termfield;db:pyhook.cid")
protoPos = arkime.field_get("protocols")
assert arkime.API_VERSION == 609
assert arkime.PORT_TCP_DST == 0x08 and arkime.PORT_UDP_SRC == 0x01

FLAGS = ["syn", "syn-ack", "ack", "psh", "rst", "fin", "urg", "ece", "cwr", "ae"]


def hook_pre_save(session, final):
    arkime_session.incref(session)
    src = arkime_session.get(session, "ip.src")
    dst = arkime_session.get(session, "dst.ip:port")
    psrc = arkime_session.get(session, "packets.src") or 0
    pdst = arkime_session.get(session, "packets.dst") or 0
    dsrc = arkime_session.get(session, "databytes.src") or 0
    ddst = arkime_session.get(session, "databytes.dst") or 0
    flags = [f for f in FLAGS if arkime_session.get(session, "tcpflags." + f)]
    protos = arkime_session.get(session, str(protoPos))  # Arkime: field must be a str; digits = position or []
    summary = "%s>%s p=%d/%d f=%s pr=%s final=%d" % (src, dst, psrc, pdst, ",".join(flags), ",".join(sorted(protos)), final)
    arkime_session.add_string(session, summaryField, summary)
    if dsrc + ddst > 0:
        arkime_session.add_int(session, ratioField, (100 * dsrc) // (dsrc + ddst))
    cid = arkime_session.get(session, "communityId")
    if cid:
        arkime_session.add_string(session, cidField, cid[:12])
    if arkime_session.get(session, "tcp.synSet"):
        arkime_session.add_tag(session, "pyhook-synset")
    if arkime_session.get(session, "port.src") is None:
        arkime_session.add_tag(session, "pyhook-noport")
    arkime_session.decref(session)


arkime.register_pre_save(hook_pre_save)
