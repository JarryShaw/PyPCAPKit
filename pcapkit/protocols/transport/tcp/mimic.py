# -*- coding: utf-8 -*-
"""Mimic Mode Tables for TCP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for TCP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.const.tcp.mp_tcp_option import MPTCPOption as Enum_MPTCPOption
from pcapkit.const.tcp.option import Option as Enum_Option
from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

__all__ = ['MIMIC_RULES', 'capable_keeps_octets']


def capable_keeps_octets(ext: 'bool | int') -> 'bool':
    """Return whether an MP_CAPABLE option keeps the octets after its Flags as octets.

    A parse reads them so, and a construction takes them so: as ``data``, or as
    the keys and the fields after them, the other refused (:issue:`4392`).

    Args:
        ext: Its ``B`` flag.

    Returns:
        Whether ``B`` is set, after which :rfc:`8684#section-3.1` leaves the
        layout to a later specification, unless the engine
        :data:`~pcapkit.utilities.config.MIMIC` names reads it as one with
        ``B`` clear, as Wireshark does (:ref:`mimic-mode-tcp`).

    .. versionadded:: 1.13.0

    """
    return bool(ext) and engine_verdict(MIMIC_RULES.mptcp_capable_layout) != 'keys'


#: What each engine does with an option breaking a rule, by site, as
#: :ref:`mimic-mode-tcp` has them: DPKT's ``TCP.unpack`` and Scapy's
#: ``TCPOptionsField.m2i`` keep each option as octets, and Wireshark reads SCPS
#: Capabilities (``'scps'``) and TCP-ENO (``'eno'``) unflagged, flags an AccECN
#: Length (``'accecn_length'``), and flags a SNACK bit-vector
#: (``'snack_bitvector'``) and an experimental
#: option's Length (``'exp_length'``), which their specifications allow. It reads
#: an ExID in 16 bits, so refuses to build one of 32 (``'exp_wide_exid'``), and
#: builds a 16-bit one whose data would read back as a 32-bit one
#: (``'exp_wide_data'``), which DPKT, Scapy and unset refuse. Each reads a
#: Reserved bit of the header set silently (``'reserved'``): ``dissect_tcp`` as
#: ``tcp.flags.res``, with no expert info, DPKT's ``TCP`` as ``_rsv`` and Scapy
#: 2.8.0's as ``reserved`` (:issue:`4323`), and an option's set silently
#: (``'option_reserved'``): ``dissect_tcpopt_qs`` masks a Quick-Start Response's
#: off, ``dissect_tcpopt_mptcp`` a Multipath TCP option's or shows them with no
#: expert info, and DPKT's ``parse_opts`` and Scapy's ``TCPOptionsField`` keep
#: either option as octets. The rest choose a layout, as their comments say.
MIMIC_RULES = RuleSet(
    Rule('scps', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('reserved', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('option_reserved', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('eno', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('accecn_length', 'wireshark', 'flag'),
    Rule('accecn_length', ('dpkt', 'scapy'), 'accept'),
    Rule('snack_bitvector', 'wireshark', 'flag'),
    Rule('exp_length', 'wireshark', 'flag'),
    Rule('exp_wide_exid', 'wireshark', 'refuse'),
    Rule('exp_wide_data', 'wireshark', 'accept'),
    # An SCPS Binding Space Identifier of 255, which ``dissect_tcpopt_scps`` reads as its one octet,
    # escaping nothing, on a parse and a construction (#2987).
    Rule('scps_binding', 'wireshark', 'octet'),
    # An experimental option's ExID, which ``dissect_tcpopt_exp`` reads in its first two octets, though
    # four hold a 32-bit one (#2987).
    Rule('exp_exid', 'wireshark', 'two_octets'),
    # An MP_CAPABLE option with B set, which each reads silently: ``dissect_tcpopt_mptcp`` reads its keys
    # by its Length, as with B clear, and DPKT's ``parse_opts`` and Scapy's ``TCPOptionsField`` keep it as
    # octets (#4392).
    Rule('mptcp_capable_ext', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('mptcp_capable_layout', 'wireshark', 'keys'),
    # An option whose Length disagrees with its fields, as ``OptionField`` asks of it: Wireshark flags it,
    # but reads a kind it has no dissector for silently, and a Multipath TCP subtype by its own lengths.
    # The list reports no subtype's surplus, which the reader refuses; ``dissect_tcpopt_mptcp`` reads a
    # short one's fields within the Length, all of DSS's, MP_FAIL's, MP_FASTCLOSE's and MP_TCPRST's, which
    # reads its reason past it (#2987), and the others' up to their variable ones (#3296).
    Rule('option_length', ('dpkt', 'scapy'), 'accept'),
    Rule('option_length', 'wireshark', 'accept', when=lambda option, mismatch: option['kind'] in (
        Enum_Option.Partial_Order_Connection_Permitted, Enum_Option.Partial_Order_Service_Profile,
        Enum_Option.TCP_Alternate_Checksum_Request)),
    Rule('option_length', 'wireshark', None, when=lambda option, mismatch: option['kind'] != Enum_Option.Multipath_TCP),
    Rule('option_length', 'wireshark', 'refuse', when=lambda option, mismatch: option['test']['subtype'] in (
        Enum_MPTCPOption.DSS, Enum_MPTCPOption.MP_FAIL, Enum_MPTCPOption.MP_FASTCLOSE, Enum_MPTCPOption.MP_TCPRST)),
    Rule('option_length', 'wireshark', 'refuse', when=lambda option, mismatch: mismatch.declared < (
        4 if option['test']['subtype'] == Enum_MPTCPOption.MP_CAPABLE else 3)),
    Rule('option_length', 'wireshark', 'accept'),
)
