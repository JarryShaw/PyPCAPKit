# -*- coding: utf-8 -*-
"""Mimic Mode Tables for BGP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for BGP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.protocols.application.bgp.const import BGP_MAX_LENGTH
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4

__all__ = ['MIMIC_RULES']


def _wireshark_marker(chained: 'bool') -> 'bool':
    """Whether Wireshark flags a Marker not all ones: :data:`False` in a segment's
    first message, where ``dissect_bgp`` finds none, and :data:`True` in one after
    another."""
    return chained


def _wireshark_classful_length(type_: 'int') -> 'bool':
    """Whether Wireshark flags a BGP-2 or BGP-3 Length breaking a rule: :data:`True`
    for a KEEPALIVE, an OPEN and a Type 6 message, the Types ``bgp_length_is_valid``
    checks, and :data:`False` otherwise."""
    return type_ in (Enum_MessageType.OPEN, Enum_MessageType.KEEPALIVE, 6)


def _wireshark_orfs(data: 'bytes') -> 'Verdict':
    """What Wireshark does with octets past the SAFI of a ROUTE-REFRESH message.

    Args:
        data: The octets.

    Returns:
        ``'refuse'`` where ``dissect_bgp_route_refresh`` reads them past the
        message as ORF entries (:rfc:`5291#section-4`), which throws; ``'flag'``
        where it flags an ORF type, an action or a prefix length; ``'accept'``
        otherwise.

    """
    flagged = False
    offset = 0
    while offset < len(data):
        if offset + 4 > len(data):
            return Verdict.REFUSE
        kind, size = data[offset + 1], int.from_bytes(data[offset + 2:offset + 4], 'big')
        offset += 4
        end = offset + size
        if kind not in (0x40, 0x80):
            flagged = True
        while kind in (0x40, 0x80) and offset < end:
            if offset >= len(data):
                return Verdict.REFUSE
            action = data[offset] >> 6
            offset += 1
            if action == 2:
                continue
            if action > 2:
                flagged = True
                continue
            if offset + 7 > len(data):
                return Verdict.REFUSE
            length = data[offset + 6]
            if length > 32:
                flagged = True
                break
            offset += 7 + (length + 7) // 8
            if offset > len(data):
                return Verdict.REFUSE
        offset = end
    return Verdict.FLAG if flagged else Verdict.ACCEPT


def _mimic_bgp_message(reader: 'BGPv4', type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':
    """What Wireshark does with a message of a Type IANA leaves unassigned or reserves.

    BGP-2 and BGP-3 ask it of a Type they do not assign, Type 5 included.

    Args:
        reader: The BGP-4 reader, whose capability parsers read a Type 6 message's
            capabilities.
        type_: Type.
        length: Length.
        data: The octets past the header.

    Returns:
        What ``dissect_bgp_pdu`` does with the three it reads: for Type 6, a
        dynamic capability message, ``'flag'`` where ``bgp_length_is_valid``
        flags a Length over 4096, and else as
        :func:`~pcapkit.protocols.application.bgpv4.mimic._mimic_bgp_items` works out
        its capabilities; for Type 5 and Type 128, a ROUTE-REFRESH and
        Cisco's, ``'refuse'`` short of its AFI, subtype and SAFI, which
        throws, and else as :func:`_wireshark_orfs` works out the octets past
        them; ``'accept'`` for another Type.

    """
    # NOTE: Imported here, as the member imports this module.
    from pcapkit.protocols.application.bgpv4.mimic import \
        _mimic_bgp_items  # pylint: disable=import-outside-toplevel

    if type_ == 6:
        return Verdict.FLAG if length > BGP_MAX_LENGTH else _mimic_bgp_items(reader, data, 3)
    if type_ in (5, 128):
        return Verdict.REFUSE if len(data) < 4 else _wireshark_orfs(data[4:])
    return Verdict.ACCEPT


def _wireshark_classful_message(type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':
    """What Wireshark does with a message of a Type BGP-2 and BGP-3 do not assign,
    which it reads as BGP-4's, as
    :func:`_mimic_bgp_message` works it out (:issue:`3296`)."""
    # NOTE: Imported here, as the member imports this module. BGP-2 and BGP-3 have no BGP-4 reader
    # to pass, so an uninitialised one stands in; no verdict reads its state.
    from pcapkit.protocols.application.bgpv4.protocol import \
        BGPv4  # pylint: disable=import-outside-toplevel

    return _mimic_bgp_message(BGPv4.__new__(BGPv4), type_, length, data)


def _scapy_classful_message(type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':  # pylint: disable=unused-argument
    """What Scapy 2.8.0 does with a message of a Type BGP-2 and BGP-3 do not assign,
    as :func:`~pcapkit.protocols.application.bgpv4.mimic._scapy_bgp_message` works it out."""
    # NOTE: Imported here, as the member imports this module.
    from pcapkit.protocols.application.bgpv4.mimic import \
        _scapy_bgp_message  # pylint: disable=import-outside-toplevel

    return _scapy_bgp_message(type_, data)


def _wireshark_classful_update(data: 'bytes') -> 'Verdict':
    """What Wireshark does with a BGP-2 or BGP-3 UPDATE, which it reads as BGP-4's, as
    :func:`~pcapkit.protocols.application.bgpv4.mimic._mimic_bgp_update` works it out
    (:issue:`4214`)."""
    # NOTE: Imported here, as the member imports this module. BGP-2 and BGP-3 have no BGP-4 reader
    # to pass, so an uninitialised one stands in; the verdict reads only its absent context.
    from pcapkit.protocols.application.bgpv4.mimic import \
        _mimic_bgp_update  # pylint: disable=import-outside-toplevel
    from pcapkit.protocols.application.bgpv4.protocol import \
        BGPv4  # pylint: disable=import-outside-toplevel

    return _mimic_bgp_update(BGPv4.__new__(BGPv4), data)


#: What each engine does with a BGP-2 or BGP-3 message breaking a rule, keyed by
#: the site: Wireshark's ``dissect_bgp`` (:file:`dissectors/packet-bgp.c`) and
#: Scapy 2.8.0's ``BGP`` layers (:file:`scapy/contrib/bgp.py`) read each as BGP-4's,
#: and DPKT's ``TCP`` dispatches no port to its ``BGP`` (:ref:`mimic-mode-bgp`).
MIMIC_RULES = RuleSet(
    # A Marker not all ones: an OPEN's (RFC 1163 and RFC 1267, section 4.1), and another's.
    Rule('marker', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('marker', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_marker),
    Rule('marker', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('classful_marker', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('classful_marker', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_marker),
    Rule('classful_marker', MimicEngine.WIRESHARK, Verdict.REFUSE),
    # A Type the RFCs do not assign.
    Rule('type', MimicEngine.WIRESHARK, _wireshark_classful_message),
    Rule('type', MimicEngine.SCAPY, _scapy_classful_message),
    # A Length over 4096, a KEEPALIVE's other than 19, or an UPDATE's below 37 (section 6.1).
    Rule('length', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('length', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_classful_length),
    Rule('length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A message short of BGP-4's layout, which both engines read it by and throw past.
    Rule('short', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.REFUSE),
    # An UPDATE, which Wireshark reads by BGP-4's layout (RFC 1163 and RFC 1267, section 4.3).
    Rule('update', MimicEngine.WIRESHARK, _wireshark_classful_update),
    # Any other rule, which neither engine checks.
    Rule('rule', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
)
