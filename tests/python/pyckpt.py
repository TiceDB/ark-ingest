# Checkpoint/spill fallback: a session attribute pickle refuses (a lambda) keeps the session in RAM
# (pinned) and makes a checkpoint save it instead of carrying it. Triggered by DNS over TCP only.
import arkime
import arkime_session


def classify(session, data, length, which):
    arkime_session.set_attr(session, "pyckpt.fn", lambda x: x + 1)
    arkime_session.add_tag(session, "pyckpt-unpicklable")


arkime.register_port_classifier("pyckpt", 53, arkime.PORT_TCP_DST, classify)
