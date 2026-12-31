# -*- coding: utf-8 -*-
"""Mimic Mode Tables for VLAN
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the 802.1Q/802.1ad VLAN tags, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


#: How each engine reads a tag's Length/Type field up to ``0x05DC``, which DPKT
#: reads as an EtherType, as its ``Ethernet._unpack_data`` looks a tag's type up
#: in ``_typesw`` and keeps the rest of the frame raw where it holds none
#: (:file:`dpkt/ethernet.py`), so its payload runs to the frame's end and is kept
#: as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:ref:`mimic-mode-vlan`).
MIMIC_RULES = RuleSet(
    Rule('length', 'dpkt', 'ethertype'),
)
