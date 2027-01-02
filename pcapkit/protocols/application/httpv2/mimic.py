# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HTTP/2
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HTTP/2, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.http.frame import Frame as Enum_Frame
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _scapy_long(type: Enum_Frame) -> bool:
    """Whether Scapy reads a frame of fixed size longer than its fields.

    Args:
        type: The frame's type.

    Returns:
        Whether it is ``PRIORITY`` or ``RST_STREAM``, whose surplus Scapy reads as a
        ``Raw`` payload; it refuses ``PING`` and ``WINDOW_UPDATE``, whose length
        ``H2PingFrame`` and ``H2WindowUpdateFrame`` assert
        (:file:`scapy/contrib/http2.py`).

    """
    return type in (Enum_Frame.PRIORITY, Enum_Frame.RST_STREAM)


#: What each engine does where a frame breaks a rule of :rfc:`9113` that
#: :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` reads past, as :attr:`HTTP._mimic
#: <pcapkit.protocols.application.http.protocol.HTTP._mimic>` describes and
#: :ref:`mimic-mode-httpv2` lists (:issue:`3273`).
MIMIC_RULES = RuleSet(
    # A frame on a stream its type is not sent on (RFC 9113, section 6).
    Rule('stream', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A SETTINGS ACK with settings, or a SETTINGS Length no multiple of 6 (section 6.5).
    Rule('ack', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('settings', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.REFUSE),
    # A frame of fixed size shorter or longer than its fields (sections 6.3, 6.4, 6.7, 6.9).
    Rule('short', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.REFUSE),
    Rule('long', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('long', MimicEngine.DPKT, Verdict.REFUSE),
    Rule('long', MimicEngine.SCAPY, Verdict.ACCEPT, when=_scapy_long),
    Rule('long', MimicEngine.SCAPY, Verdict.REFUSE),
    # A Pad Length past the frame (sections 6.1, 6.2, 6.6).
    Rule('padding', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.REFUSE),
    # A setting out of its range (section 6.5.2), or a WINDOW_UPDATE increment of 0 (section 6.9).
    Rule('enable_push', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('window_size', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('frame_size', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('increment', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A promised stream no server opens (sections 5.1.1, 6.6).
    Rule('promised', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A stream depending on itself (RFC 7540, section 5.3.1).
    Rule('dependency', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
)
