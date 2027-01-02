# -*- coding: utf-8 -*-
"""Mimic Mode Tables for CDP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for CDP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the padding their verdicts give.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_VERSION', 'MIMIC_PADDING']


#: Each engine's verdict on a version other than ``1``, in a packet PPP carries
#: (``'ppp'``), where neither DPKT nor Scapy reads CDP, or in any other, alone,
#: under SNAP or after an EtherType (``'other'``), as their CDP classes read and
#: build it (:ref:`mimic-mode-cdp`).
MIMIC_VERSION = RuleSet(
    Rule('other', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('ppp', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)


#: The lowest last octet of an odd count each engine pads as ``0xFF`` and the
#: octet less one, padding a lower one as a zero and the octet, keyed as
#: :data:`MIMIC_VERSION` is; :rfc:`1071` pads a zero after it (:ref:`mimic-mode-cdp`).
MIMIC_PADDING = RuleSet(
    Rule('other', MimicEngine.WIRESHARK, 0x80),
    Rule('other', MimicEngine.SCAPY, 0x81),
    Rule('ppp', MimicEngine.WIRESHARK, 0x80),
)


def _pad_odd(octets: bytes, high: int) -> bytes:
    """``octets``, an odd count, with the last padded as an engine pads it: as
    ``0xFF`` and the octet less one from ``high``, its verdict at
    :data:`MIMIC_PADDING`, and as a zero and the octet below it."""
    last = octets[-1]
    return octets[:-1] + (bytes((0xFF, last - 1)) if last >= high else bytes((0x00, last)))
