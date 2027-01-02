# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HTTP/1.*
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HTTP/1.*, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import re

from pcapkit.protocols.application.http.const import _RE_WIRESHARK_TOKEN
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _wireshark_leading(line: bytes) -> bool:
    """Whether Wireshark accepts a whitespace-led line after the start line.

    Args:
        line: The line, CRLF excluded.

    Returns:
        :data:`False` for one with a colon, whose name ``process_header`` reports as
        ``ei_http_bad_header_name``, as the RFC has it, and :data:`True` for one with
        none, at which ``dissect_http_message`` ends the field section silently
        (:file:`dissectors/packet-http.c`).

    """
    return b':' not in line.split(b'\r\n', 1)[0]


def _wireshark_name(line: bytes) -> bool:
    """Whether Wireshark accepts a field line whose name is no token.

    Args:
        line: The field line, CRLF excluded.

    Returns:
        :data:`True` for a name ``valid_header_name`` accepts, and :data:`False` for
        one it reports as ``ei_http_bad_header_name`` (:file:`dissectors/packet-http.c`).

    """
    return _RE_WIRESHARK_TOKEN.match(line.split(b':', 1)[0]) is not None


def _wireshark_value(line: bytes) -> bool:
    """Whether Wireshark accepts a field line whose value holds a CR, LF or NUL.

    Args:
        line: The field line, CRLF excluded.

    Returns:
        :data:`False` for a NUL before any CR or LF, which
        ``detect_trailing_stray_characters`` reports as
        ``ei_string_trailing_characters`` in the line ``process_header`` adds, and
        :data:`True` otherwise, as ``tvb_find_line_end`` ends the line silently at a CR
        or LF (:file:`dissectors/packet-http.c`, :file:`proto.c`, :file:`tvbuff.c`).

    """
    head = re.split(rb'[\r\n]', line, maxsplit=1)[0]
    return b'\x00' not in head.partition(b':')[2]


def _dpkt_refuses(line: bytes) -> bool:
    """Whether dpkt refuses a line of the field section.

    Args:
        line: The line, CRLF excluded.

    Returns:
        :data:`True` where ``parse_headers``, reading the line to each LF, stripped,
        meets one whose text before its first colon is not one word, before an empty
        one ends its field section; :data:`False` otherwise (:file:`dpkt/http.py`).

    """
    for part in line.split(b'\n'):
        text = part.strip().decode('ascii', 'ignore')
        if not text:
            break
        if len(text.split(':', 1)[0].split()) != 1:
            return True
    return False


#: What each engine does where a message breaks a rule of :rfc:`9112` or
#: :rfc:`9110` that :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`
#: reads past, as :attr:`HTTP._mimic
#: <pcapkit.protocols.application.http.protocol.HTTP._mimic>` describes and
#: :ref:`mimic-mode-httpv1` lists (:issue:`3273`). Each predicate is given the line.
MIMIC_RULES = RuleSet(
    # Whitespace between the start line and the first field (RFC 9112, section 2.2).
    Rule('leading', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('leading', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_leading),
    Rule('leading', MimicEngine.DPKT, Verdict.REFUSE, when=_dpkt_refuses),
    Rule('leading', MimicEngine.DPKT, Verdict.ACCEPT),
    # A field line with no colon (RFC 9112, section 5).
    Rule('colon', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('colon', MimicEngine.DPKT, Verdict.REFUSE, when=_dpkt_refuses),
    Rule('colon', MimicEngine.DPKT, Verdict.ACCEPT),
    # A field name that is no token (RFC 9110, section 5.1), as with whitespace
    # before the colon (RFC 9112, section 5.1).
    Rule('name', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('name', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_name),
    Rule('name', MimicEngine.DPKT, Verdict.REFUSE, when=_dpkt_refuses),
    Rule('name', MimicEngine.DPKT, Verdict.ACCEPT),
    # A CR, LF or NUL in a field value (RFC 9110, section 5.5).
    Rule('value', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('value', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_value),
    Rule('value', MimicEngine.DPKT, Verdict.REFUSE, when=_dpkt_refuses),
    Rule('value', MimicEngine.DPKT, Verdict.ACCEPT),
    # A status code outside 100 to 599 (RFC 9110, section 15).
    Rule('status', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
)
