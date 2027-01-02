# -*- coding: utf-8 -*-
"""Mimic Mode Tables for VLAN
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for the 802.1Q/802.1ad VLAN tags, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict
from pcapkit.utilities.exceptions import UnsupportedCall

if TYPE_CHECKING:
    from pcapkit.protocols.link.link import Link

__all__ = ['MIMIC_RULES']


# NOTE: ``tag`` is typed as a Link, as VLAN's own index_member is typed to always raise (#4432).
def _tpid(tag: Link | type[Link] | None) -> Enum_EtherType | None:
    """The TPID naming a tag.

    Args:
        tag: The tag, a :class:`~pcapkit.protocols.link.vlan.protocol.VLAN` or
            its class, whose :meth:`~pcapkit.protocols.protocol.ProtocolBase.index_member`
            names its TPID; :data:`None` where it is not known, as for a header
            schema unpacked on its own.

    Returns:
        The TPID; :data:`None` for a tag that names none, or none given.

    """
    if tag is None:
        return None
    try:
        return cast('Enum_EtherType', tag.index_member())
    except UnsupportedCall:
        return None


def _wireshark_reads_ethertype(tag: Link | type[Link] | None) -> bool:
    """Whether Wireshark reads a tag's Length/Type field up to ``0x05DC`` as an EtherType.

    Args:
        tag: The tag, as ``_tpid`` takes it.

    Returns:
        :data:`True` for a service tag, as ``dissect_ieee8021ad`` hands its field to
        the EtherType table (:file:`dissectors/packet-ieee8021ah.c`); :data:`False`
        for any other, as unset (:issue:`4439`).

    """
    return _tpid(tag) == Enum_EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier


def _wireshark_reads_ipx(tag: Link, payload: bytes) -> bool:
    """Whether Wireshark reads a payload a tag's length bounds as a Novell raw 802.3 frame's IPX packet.

    Args:
        tag: The tag, as ``_tpid`` takes it.
        payload: The payload the tag's Length/Type field bounds.

    Returns:
        :data:`True` where it opens with ``0xFFFF`` behind a customer tag; :data:`False`
        behind a tag that names no TPID, as unset (:issue:`4432`), and behind a
        service tag, whose field Wireshark reads as an EtherType (:issue:`4439`).

    """
    return _tpid(tag) == Enum_EtherType.Customer_VLAN_Tag_Type and payload[:2] == b'\xff\xff'


#: How each engine reads a tag's Length/Type field up to ``0x05DC``, by site
#: (:ref:`mimic-mode-vlan`):
#:
#: * ``length``, the field, which DPKT reads as an EtherType (``'ethertype'``), as
#:   its ``Ethernet._unpack_data`` looks a tag's type up in ``_typesw`` and keeps
#:   the rest of the frame raw where it holds none (:file:`dpkt/ethernet.py`), so
#:   its payload runs to the frame's end and is kept as
#:   :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. Wireshark reads it as an
#:   EtherType in a service tag, as ``dissect_ieee8021ad`` hands the field to the
#:   EtherType table (:file:`dissectors/packet-ieee8021ah.c`), whose codes up to
#:   ``0x05DC`` are the five :file:`dissectors/packet-ppp.c` registers: ``0x0059``
#:   (PPP Muxing), ``0x0061``, ``0x0065`` and ``0x0067`` (RTP IPHC headers), and
#:   ``0x00FD`` (a compressed datagram). :mod:`pcapkit` departs there, keeping the
#:   payload as ``Raw``, as it has no class for any of them. Its ``when`` takes the
#:   tag (:issue:`4439`);
#: * ``client_data``, the payload the field bounds where it opens with ``0xFFFF``,
#:   a Novell raw 802.3 frame's IPX Checksum, which Wireshark reads as
#:   :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` (``'ipx'``) behind a
#:   customer tag, as ``dissect_vlan`` finds no 802.2 header there
#:   (:file:`dissectors/packet-vlan.c`). Its ``when`` takes the tag and the
#:   payload (:issue:`4432`).
MIMIC_RULES = RuleSet(
    Rule('length', MimicEngine.DPKT, Verdict.ETHERTYPE),
    Rule('length', MimicEngine.WIRESHARK, Verdict.ETHERTYPE, when=_wireshark_reads_ethertype),
    Rule('client_data', MimicEngine.WIRESHARK, Verdict.IPX, when=_wireshark_reads_ipx),
)
