# -*- coding: utf-8 -*-
"""Mimic Mode Tables for DHCP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for DHCP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.dhcp.option import Option as Enum_Option
from pcapkit.protocols.application.dhcp.const import SIZES
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES', 'MIMIC_SIZES']


def _wireshark_client_ndi(data: bytes) -> bool:
    """Whether Wireshark refuses a Client Network Interface Identifier option of a length other than its size.

    Its handler reads the option by its type, so more than the length decides,
    and throws where it reads past the option's data.

    Args:
        data: Option data.

    Returns:
        Whether it reads past ``data``, as for no octets, or a type 1 short of
        its 3; otherwise it reads the option without expert info.

    """
    return not data or (data[0] == 1 and len(data) < 3)


def _wireshark_subnet_selection(data: bytes) -> bool:
    """Whether Wireshark reads a Subnet Selection option of a length other than its size silently.

    Its handler reads the option by its ``ipv4_list`` type, at any multiple of
    4, which no bounded Length range holds, as concatenated instances take any
    length (:rfc:`3396#section-7`).

    Args:
        data: Option data.

    Returns:
        Whether it is a multiple of 4, which it reads without expert info;
        otherwise it flags the length, which
        :func:`~pcapkit.utilities.conformance.check_length` checks.

    """
    return not len(data) % 4


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, and
#: :ref:`mimic-mode-dhcp` lists (:issue:`4198`): an option of a fixed size by
#: its code, where no Length rule of :data:`MIMIC_SIZES` holds Wireshark's, and a
#: Domain Search name as ``'domain_name'``.
MIMIC_RULES = RuleSet(
    Rule(Enum_Option.Client_NDI, MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_client_ndi),
    Rule(Enum_Option.Client_NDI, MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule(Enum_Option.Subnet_Selection_Option, MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_subnet_selection),
    Rule('domain_name', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Domain Search name, as Wireshark's ``expand_dns_name`` reads it.
    Rule('domain_name_text', MimicEngine.WIRESHARK, Verdict.EXPAND),
)


#: The Lengths each engine :data:`~pcapkit.utilities.config.MIMIC` names reads an option of
#: :data:`~pcapkit.protocols.application.dhcp.const.SIZES` at, by its code, as
#: :ref:`mimic-mode-dhcp` has them (:issue:`3946`, :issue:`3945`): each the fields of a
#: :class:`~pcapkit.utilities.conformance.Length`, or ``'accept'`` where the engine reads every
#: Length silently, as DPKT's ``DHCP.unpack`` and Scapy 2.8.0's ``DHCPOptionsField.m2i`` do.
#: Wireshark's ``dhcp_handle_basic_types`` flags another Length, but its handlers read an Option
#: Overload or a DHCP Message Type of an octet or more, and a Client Machine Identifier of any
#: Length, silently, and refuse a DHCP Message Type of no octets, which they read past.
MIMIC_SIZES = RuleSet(
    *(Rule(code, (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT) for code in SIZES),
    Rule(Enum_Option.Overload, MimicEngine.WIRESHARK, (1, False)),
    Rule(Enum_Option.DHCP_Msg_Type, MimicEngine.WIRESHARK, (1, False, (), (0,))),
    Rule(Enum_Option.UUID_GUID, MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
