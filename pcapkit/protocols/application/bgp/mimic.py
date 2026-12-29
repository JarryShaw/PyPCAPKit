# -*- coding: utf-8 -*-
"""Mimic Mode Tables for BGP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for BGP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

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


def _wireshark_classful_message(type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':
    """What Wireshark does with a message of a Type BGP-2 and BGP-3 do not assign,
    which it reads as BGP-4's, as
    :meth:`BGPv4._mimic_bgp_message <pcapkit.protocols.application.bgpv4.protocol.BGPv4._mimic_bgp_message>`
    works it out (:issue:`3296`)."""
    # NOTE: Imported here, as the member imports this module; uninitialised, as no verdict reads its state.
    from pcapkit.protocols.application.bgpv4.protocol import \
        BGPv4  # pylint: disable=import-outside-toplevel

    return BGPv4.__new__(BGPv4)._mimic_bgp_message(type_, length, data)  # pylint: disable=protected-access


def _scapy_classful_message(type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':  # pylint: disable=unused-argument
    """What Scapy 2.8.0 does with a message of a Type BGP-2 and BGP-3 do not assign,
    as :meth:`BGPv4._scapy_bgp_message <pcapkit.protocols.application.bgpv4.protocol.BGPv4._scapy_bgp_message>`
    works it out."""
    # NOTE: Imported here, as the member imports this module; uninitialised, as no verdict reads its state.
    from pcapkit.protocols.application.bgpv4.protocol import \
        BGPv4  # pylint: disable=import-outside-toplevel

    return BGPv4.__new__(BGPv4)._scapy_bgp_message(type_, data)  # pylint: disable=protected-access


def _wireshark_classful_update(data: 'bytes') -> 'Verdict':
    """What Wireshark does with a BGP-2 or BGP-3 UPDATE, which it reads as BGP-4's, as
    :meth:`BGPv4._mimic_bgp_update <pcapkit.protocols.application.bgpv4.protocol.BGPv4._mimic_bgp_update>`
    works it out (:issue:`4214`)."""
    # NOTE: Imported here, as the member imports this module; uninitialised, as no verdict reads its state.
    from pcapkit.protocols.application.bgpv4.protocol import \
        BGPv4  # pylint: disable=import-outside-toplevel

    return BGPv4.__new__(BGPv4)._mimic_bgp_update(data)  # pylint: disable=protected-access


#: What each engine does with a BGP-2 or BGP-3 message breaking a rule, keyed by
#: the site: Wireshark's ``dissect_bgp`` (:file:`dissectors/packet-bgp.c`) and
#: Scapy 2.8.0's ``BGP`` layers (:file:`scapy/contrib/bgp.py`) read each as BGP-4's,
#: and DPKT's ``TCP`` dispatches no port to its ``BGP`` (:ref:`mimic-mode-bgp`).
MIMIC_RULES = RuleSet(
    # A Marker not all ones: an OPEN's (RFC 1163 and RFC 1267, section 4.1), and another's.
    Rule('marker', 'scapy', 'refuse'),
    Rule('marker', 'wireshark', 'flag', when=_wireshark_marker),
    Rule('marker', 'wireshark', 'refuse'),
    Rule('classful_marker', 'scapy', 'refuse'),
    Rule('classful_marker', 'wireshark', 'flag', when=_wireshark_marker),
    Rule('classful_marker', 'wireshark', 'refuse'),
    # A Type the RFCs do not assign.
    Rule('type', 'wireshark', _wireshark_classful_message),
    Rule('type', 'scapy', _scapy_classful_message),
    # A Length over 4096, a KEEPALIVE's other than 19, or an UPDATE's below 37 (section 6.1).
    Rule('length', 'scapy', 'accept'),
    Rule('length', 'wireshark', 'flag', when=_wireshark_classful_length),
    Rule('length', 'wireshark', 'accept'),
    # A message short of BGP-4's layout, which both engines read it by and throw past.
    Rule('short', ('wireshark', 'scapy'), 'refuse'),
    # An UPDATE, which Wireshark reads by BGP-4's layout (RFC 1163 and RFC 1267, section 4.3).
    Rule('update', 'wireshark', _wireshark_classful_update),
    # Any other rule, which neither engine checks.
    Rule('rule', ('wireshark', 'scapy'), 'accept'),
)
