# Robustness (parity-safe part): callbacks that misbehave must not crash the host.
#  * a classifier that raises after registering parsers
#  * a parser that raises (Arkime unregisters it for that session: its tag appears once per session)
#  * a parser that returns a non-int (treated as 0)
#  * a pre_save hook that raises for some sessions
import arkime
import arkime_session

countField = arkime.field_define("pyrobust.raisecalls", "kind:integer;db:pyrobust.raisecalls")


def raising_parser(session, data, length, which):
    n = arkime_session.get_attr(session, "pyrobust.n") or 0
    arkime_session.set_attr(session, "pyrobust.n", n + 1)
    raise RuntimeError("parser failure")


def nonint_parser(session, data, length, which):
    arkime_session.add_tag(session, "pyrobust-nonint")
    return "not an int"


def classify(session, data, length, which):
    arkime_session.add_protocol(session, "pyrobust")
    arkime_session.register_parser(session, raising_parser)
    arkime_session.register_parser(session, nonint_parser)
    raise ValueError("classifier failure after registering")


def pre_save(session, final):
    n = arkime_session.get_attr(session, "pyrobust.n")
    if n is not None:
        arkime_session.add_int(session, countField, n)
    if (arkime_session.get(session, "port.dst") or 0) % 2 == 1:
        raise KeyError("odd port")


arkime.register_tcp_classifier("pyrobust", 0, b"GET ", classify)
arkime.register_pre_save(pre_save)
