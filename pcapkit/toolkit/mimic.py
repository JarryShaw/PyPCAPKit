# -*- coding: utf-8 -*-
"""Mimic Mode Tables for the ToolKit
=======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the adapters of :mod:`pcapkit.toolkit`, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: Chunk types `Scapy`_ 2.8.0 dissects with a class of their own, the keys of
#: ``sctpchunktypescls`` in :file:`scapy/layers/sctp.py` whose class it defines;
#: ``_SCTPChunkGuessPayload.default_payload_class`` there reads any other type,
#: and every chunk after it, as raw data (:issue:`3230`). Scapy 2.6.0, the
#: ``Scapy`` extra's floor, has the same. ``test_the_installed_scapy_agrees``
#: in :file:`tests/utilities/test_mimic_3230_unit.py` fails once the release CI
#: pins dissects another set, so a bump of that pin (:issue:`3404`) is when this
#: one and its version move.
_SCAPY_SCTP_CHUNKS = frozenset({
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    0x0E, 0x0F, 0x40, 0x80, 0x82, 0x84, 0xC0, 0xC1, 0xC2,
})


#: Each site's verdicts, by engine, as :ref:`mimic-mode-toolkit-pcap` has them.
#: Its site is an SCTP chunk's type, by whether it stops the reading of its
#: packet's chunks (``'sctp_stops'``): Wireshark's ``dissect_sctp_chunks`` and
#: DPKT's ``SCTP.unpack`` read every chunk, and Scapy stops at a type it has no
#: class for (:issue:`3224`, :issue:`3230`).
MIMIC_RULES = RuleSet(
    Rule('sctp_stops', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.READ),
    Rule('sctp_stops', MimicEngine.SCAPY, Verdict.STOP, when=lambda kind: kind not in _SCAPY_SCTP_CHUNKS),
    Rule('sctp_stops', MimicEngine.SCAPY, Verdict.READ),
)
