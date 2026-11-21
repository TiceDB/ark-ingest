# Trivial classifier for the Python overhead benchmark: tag TCP sessions whose first payload starts with "GET ".
import arkime
import arkime_session


def classify(session, data, length, which):
    arkime_session.add_tag(session, "py-get")


arkime.register_tcp_classifier("benchget", 0, bytes("GET ", "ascii"), classify)
