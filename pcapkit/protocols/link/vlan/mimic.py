# -*- coding: utf-8 -*-
"""Mimic Mode Tables for VLAN
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the 802.1Q/802.1ad VLAN tags, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.utilities.conformance import Rule, RuleSet
from pcapkit.utilities.exceptions import UnsupportedCall

if TYPE_CHECKING:
    from pcapkit.protocols.link.link import Link

__all__ = ['MIMIC_RULES']


# NOTE: ``tag`` is typed as a Link, as VLAN's own index_member is typed to always raise (#4432).
def _wireshark_reads_ipx(tag: 'Link', payload: 'bytes') -> 'bool':
    """Whether Wireshark reads a payload a tag's length bounds as a Novell raw 802.3 frame's IPX packet.

    Args:
        tag: The tag, a :class:`~pcapkit.protocols.link.vlan.protocol.VLAN`, whose
            :meth:`~pcapkit.protocols.protocol.ProtocolBase.index_member` names its TPID.
        payload: The payload the tag's Length/Type field bounds.

    Returns:
        :data:`True` where it opens with ``0xFFFF`` behind a customer tag; :data:`False`
        behind a service tag, and behind a tag that names no TPID, as unset
        (:issue:`4432`).

    """
    try:
        tpid = tag.index_member()
    except UnsupportedCall:
        return False
    return tpid == Enum_EtherType.Customer_VLAN_Tag_Type and payload[:2] == b'\xff\xff'


#: How each engine reads a tag's Length/Type field up to ``0x05DC``, by site
#: (:ref:`mimic-mode-vlan`):
#:
#: * ``length``, the field, which DPKT reads as an EtherType (``'ethertype'``), as
#:   its ``Ethernet._unpack_data`` looks a tag's type up in ``_typesw`` and keeps
#:   the rest of the frame raw where it holds none (:file:`dpkt/ethernet.py`), so
#:   its payload runs to the frame's end and is kept as
#:   :class:`~pcapkit.protocols.misc.raw.protocol.Raw`;
#: * ``client_data``, the payload the field bounds where it opens with ``0xFFFF``,
#:   a Novell raw 802.3 frame's IPX Checksum, which Wireshark reads as
#:   :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` (``'ipx'``) behind a
#:   customer tag, as ``dissect_vlan`` finds no 802.2 header there
#:   (:file:`dissectors/packet-vlan.c`), but not behind a service tag, whose field
#:   it reads as an EtherType (:file:`dissectors/packet-ieee8021ah.c`). Its
#:   ``when`` takes the tag and the payload (:issue:`4432`).
MIMIC_RULES = RuleSet(
    Rule('length', 'dpkt', 'ethertype'),
    Rule('client_data', 'wireshark', 'ipx', when=_wireshark_reads_ipx),
)
