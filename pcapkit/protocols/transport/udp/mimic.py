# -*- coding: utf-8 -*-
"""Mimic Mode Tables for UDP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for UDP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _wireshark_port(ports: tuple[int, int], bound: set[int]) -> int:
    """The port Wireshark looks a datagram's next layer up by, for :meth:`UDP._next_layer_port
    <pcapkit.protocols.transport.udp.protocol.UDP._next_layer_port>`.

    Args:
        ports: Source and destination ports.
        bound: Ports either registry binds.

    Returns:
        The lower port, unless only the higher one is in ``bound``, as
        ``decode_udp_ports`` tries the lower port, then the higher.

    """
    low, high = sorted(ports)
    return high if low not in bound and high in bound else low


#: Each site's verdicts on a datagram breaking a rule.
#: The first site is a Length below its header length 8 (``'length'``), which
#: Wireshark flags as ``ei_udp_length_bad`` and DPKT and Scapy read silently;
#: the rest choose a layout, as their comments say (:ref:`mimic-mode-udp`).
MIMIC_RULES = RuleSet(
    Rule('length', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # The surplus area, which no engine reads as options (#4332), FRAG and the UNSAFE ones included, nor
    # reassembles (#4438): Wireshark's ``decode_udp_ports`` hands on the octets the Length counts alone, DPKT's
    # ``UDP`` reads no Length, keeping them in its data, and Scapy's ``UDP.extract_padding`` keeps them as padding.
    Rule('options', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.UNREAD),
    # The port a next layer is looked up by, which ``decode_udp_ports`` takes as the lower one first
    # (#3763).
    Rule('next_port', MimicEngine.WIRESHARK, Verdict.LOWER),
    # The registry it is looked up in, which ``decode_udp_ports`` takes as the destination-port one for
    # either port (#3763).
    Rule('next_registry', MimicEngine.WIRESHARK, Verdict.EITHER),
)
