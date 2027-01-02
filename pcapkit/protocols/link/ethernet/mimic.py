# -*- coding: utf-8 -*-
"""Mimic Mode Tables for Ethernet
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for Ethernet, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


#: How each engine reads a payload a Length/Type field up to ``0x05DC`` bounds that
#: opens with ``0xFFFF``, a Novell raw 802.3 frame's IPX Checksum: as
#: :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` (``'ipx'``), by
#: Wireshark, as ``check_is_802_2`` finds no 802.2 header there
#: (:file:`dissectors/packet-eth.c`), and by DPKT, as ``Ethernet.unpack`` reads
#: one as IPX (:file:`dpkt/ethernet.py`) (:ref:`mimic-mode-ethernet`,
#: :issue:`4432`).
MIMIC_RULES = RuleSet(
    Rule('client_data', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.IPX,
         when=lambda payload: payload[:2] == b'\xff\xff'),
)
