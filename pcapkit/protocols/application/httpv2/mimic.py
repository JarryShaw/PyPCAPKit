# -*- coding: utf-8 -*-
"""Mimic Mode Tables for HTTP/2
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for HTTP/2, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.const.http.frame import Frame as Enum_Frame
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


def _scapy_long(type: 'Enum_Frame') -> 'bool':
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


#: What each engine does where a frame breaks a rule of :rfc:`9113` this class
#: reads past, as :attr:`HTTP._mimic
#: <pcapkit.protocols.application.http.protocol.HTTP._mimic>` describes and
#: :ref:`mimic-mode-httpv2` lists (:issue:`3273`).
MIMIC_RULES = RuleSet(
    # A frame on a stream its type is not sent on (RFC 9113, section 6).
    Rule('stream', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A SETTINGS ACK with settings, or a SETTINGS Length no multiple of 6 (section 6.5).
    Rule('ack', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('settings', ('wireshark', 'dpkt', 'scapy'), 'refuse'),
    # A frame of fixed size shorter or longer than its fields (sections 6.3, 6.4, 6.7, 6.9).
    Rule('short', ('wireshark', 'dpkt', 'scapy'), 'refuse'),
    Rule('long', 'wireshark', 'accept'),
    Rule('long', 'dpkt', 'refuse'),
    Rule('long', 'scapy', 'accept', when=_scapy_long),
    Rule('long', 'scapy', 'refuse'),
    # A Pad Length past the frame (sections 6.1, 6.2, 6.6).
    Rule('padding', ('wireshark', 'dpkt', 'scapy'), 'refuse'),
    # A setting out of its range (section 6.5.2), or a WINDOW_UPDATE increment of 0 (section 6.9).
    Rule('enable_push', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('window_size', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('frame_size', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('increment', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A promised stream no server opens (sections 5.1.1, 6.6).
    Rule('promised', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    # A stream depending on itself (RFC 7540, section 5.3.1).
    Rule('dependency', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)
