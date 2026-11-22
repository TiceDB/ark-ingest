# ark-ingest only: hazards that are undefined behaviour / process exit in Arkime (raw pointer handles).
# Every one of them must be a clean Python exception or a logged no-op, never a crash.
import arkime
import arkime_session
import arkime_packet

resField = arkime.field_define("pyhazard.result", "kind:termfield;db:pyhazard.result;count:true")
kept = []
stale = []
current = [None]


def note(session, what):
    arkime_session.add_string(session, resField, what)


def keeping_parser(session, data, length, which):
    if kept:
        try:
            kept[-1][0]
            note(session, "kept-view-readable")
        except ValueError:
            note(session, "kept-view-released")
        try:
            s = kept[-1][0:1]
            note(session, "kept-slice-ok")
        except ValueError:
            note(session, "kept-slice-released")
    kept.append(data)
    if len(kept) > 4:
        del kept[0]
    # bogus handles
    for bad in (0, 12345678901, -1):
        try:
            arkime_session.add_tag(bad, "x")
            note(session, "bogus-accepted")
        except (ValueError, OverflowError):
            note(session, "bogus-rejected")
    try:
        arkime_session.parser_buf_del(session, 0, 1)  # a session handle is not a parser-buf handle
        note(session, "pb-accepted")
    except ValueError:
        note(session, "pb-rejected")
    try:
        arkime_packet.get(session, "pktlen")
        note(session, "pkt-accepted")
    except ValueError:
        note(session, "pkt-rejected")
    # stale handle of an earlier session
    if stale and stale[0] != session:
        try:
            arkime_session.add_tag(stale[0], "stale")
            note(session, "stale-accepted")
        except ValueError:
            note(session, "stale-rejected")
    if not stale:
        stale.append(session)
    # the latest handle any callback published: with several shards (per-shard / free-threaded) it may be a
    # session another thread is processing right now; only that thread may use it
    other = current[0]
    current[0] = session
    if other is not None and other != session:
        try:
            arkime_session.add_tag(other, "foreign")
            note(session, "foreign-accepted")
        except ValueError:
            note(session, "foreign-rejected")
    # unknown field expression: -1 / False instead of exiting
    note(session, "unknown-pos-%d" % arkime.field_get("no.such.field"))
    note(session, "unknown-add-%s" % arkime_session.add_string(session, "no.such.field", "v"))
    try:
        arkime.field_define("late.field", "kind:termfield;db:late.field")
        note(session, "late-define-accepted")
    except RuntimeError:
        note(session, "late-define-rejected")
    try:
        arkime_session.add_string(session, resField, "nul\x00byte")
    except ValueError:
        note(session, "nul-rejected")
    return 0


def classify(session, data, length, which):
    arkime_session.add_protocol(session, "pyhazard")
    arkime_session.register_parser(session, keeping_parser)
    arkime_session.register_parser(session, keeping_parser)  # duplicate: ignored like Arkime


def big_int_parser(session, data, length, which):
    return 1 << 80  # overflows C long -> unregistered


def register_big(session, data, length, which):
    arkime_session.register_parser(session, big_int_parser)


arkime.register_tcp_classifier("pyhazard", 0, b"GET ", classify)
arkime.register_tcp_classifier("pyhazard-big", 0, b"HTTP", register_big)
