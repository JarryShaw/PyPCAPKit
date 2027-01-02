# -*- coding: utf-8 -*-
"""Mimic Mode Tables for the Link Layer
==========================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the Link Layer, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_UNREGISTERED_ETHERTYPES']


#: The EtherTypes no EtherType registry holds that an engine reads as a protocol
#: all the same, keyed by the site that imports an EtherType's payload: an
#: EtherType field (``'ethertype'``) or GRE's Protocol Type (``'gre'``). It holds
#: CDP's ``0x2000``, read as
#: :class:`~pcapkit.protocols.application.cdp.protocol.CDP`: by DPKT at each
#: site, as its ``Ethernet._typesw`` maps ``ETH_TYPE_CDP``
#: (:file:`dpkt/ethernet.py`), and by Wireshark at GRE's alone, as
#: ``proto_reg_handoff_cdp`` binds ``gre.proto`` (:file:`dissectors/packet-cdp.c`)
#: (:issue:`4035`).
MIMIC_UNREGISTERED_ETHERTYPES = RuleSet(
    Rule('ethertype', MimicEngine.DPKT, frozenset({0x2000})),
    Rule('gre', (MimicEngine.WIRESHARK, MimicEngine.DPKT), frozenset({0x2000})),
)
