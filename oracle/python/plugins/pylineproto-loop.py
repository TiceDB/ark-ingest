# Realistic user parser: a TCP classifier + register_parser_buf line-protocol parser.
#
# Recognises plain-text request/response protocols that start with an upper-case verb (HTTP, SMTP-like,
# FTP, POP3, ...), and dissects them line by line from the reassembled stream: the request verb and
# target, response status codes, a header count, and tags. Exercises field_define (several kinds),
# register_tcp_classifier on several byte patterns, register_parser_buf with parser_buf_del, add_string,
# add_int, add_tag, add_protocol, has_protocol, field_get and get().
import arkime
import arkime_session

verbField = arkime.field_define("pyline.verb", "kind:termfield;db:pyline.verb;count:true")
targetField = arkime.field_define("pyline.target", "kind:termfield;db:pyline.target")
statusField = arkime.field_define("pyline.status", "kind:integer;db:pyline.status;count:true")
linesField = arkime.field_define("pyline.lines", "kind:integer;db:pyline.lines")
hostField = arkime.field_define("pyline.host", "kind:lotermfield;db:pyline.host")

VERBS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"USER", b"EHLO", b"HELO", b"OPTI")


def parse_line(session, line, which, state):
    state[which] += 1
    if which == 0:
        parts = line.split(b" ")
        if state[0] == 1 and len(parts) >= 2:
            arkime_session.add_string(session, verbField, parts[0].decode("latin-1"))
            arkime_session.add_string(session, targetField, parts[1].decode("latin-1")[:64])
        elif line[:5].lower() == b"host:":
            arkime_session.add_string(session, hostField, line[5:].strip().decode("latin-1").lower())
    else:
        if line[:5] == b"HTTP/" and len(line) >= 12:
            try:
                arkime_session.add_int(session, statusField, int(line[9:12]))
            except ValueError:
                arkime_session.add_tag(session, "pyline-bad-status")
        elif len(line) >= 3 and line[:3].isdigit() and state[1] == 1:
            arkime_session.add_int(session, statusField, int(line[:3]))


def line_parser(session, pb, buf, which):
    state = arkime_session.get_attr(session, "pyline.state")
    data = bytes(buf)  # copy: the memoryview is only valid during the callback
    used = 0
    while True:
        nl = data.find(b"\n", used)
        if nl < 0:
            break
        parse_line(session, data[used:nl].rstrip(b"\r"), which, state)
        used = nl + 1
        if state[0] + state[1] > 200:
            arkime_session.add_int(session, linesField, state[0] + state[1])
            arkime_session.add_tag(session, "pyline-long")
            return -1
    if used:
        arkime_session.parser_buf_del(pb, which, used)
    elif len(data) >= 4096:
        # no line terminator in a full buffer: not a line protocol after all
        arkime_session.add_tag(session, "pyline-binary")
        return -1
    return 0


def save(session, final):
    state = arkime_session.get_attr(session, "pyline.state")
    if state is not None and final:
        arkime_session.add_int(session, linesField, state[0] + state[1])


def classify(session, data, length, which):
    if arkime_session.get_attr(session, "pyline.state") is not None:
        return
    arkime_session.set_attr(session, "pyline.state", [0, 0])
    arkime_session.add_protocol(session, "pyline")
    if arkime_session.has_protocol(session, "pyline"):
        arkime_session.add_tag(session, "pyline-dir%d" % which)
    arkime_session.register_parser_buf(session, line_parser)


# One registration name per pattern: Arkime keys Python callbacks by "<name>:<function __name__>" and
# silently drops a second registration with the same key (ark-ingest: pythonCallbackNameKeys=true).
for v in VERBS:  # same name + same callback: Arkime keeps only the first
    arkime.register_tcp_classifier("pyline", 0, v, classify)
arkime.register_pre_save(save)
