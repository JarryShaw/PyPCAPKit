# -*- coding: utf-8 -*-
"""Mimic Mode Tables for NTPControl
======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for NTPControl, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the engine facts their records read.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ntp.control_opcode import ControlOpcode as Enum_ControlOpcode
from pcapkit.protocols.application.ntp.const import NTP_CONTROL_HEADER_LENGTH
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES', 'NTP_WIRESHARK_CONTROL_ALIGN', 'NTP_WIRESHARK_AUTH_OPCODES']

#: The boundary ``dissect_ntp_ctrl`` pads a control message to before its
#: authenticator, from the message's first octet.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_WIRESHARK_CONTROL_ALIGN = 8
#: The Opcodes of a response whose data ``dissect_ntp_ctrl`` reads the padding and
#: authenticator after, as it does in every request.
#:
#: .. versionadded:: 1.11.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.ntp.const` (:issue:`4338`).
NTP_WIRESHARK_AUTH_OPCODES = frozenset({
    Enum_ControlOpcode.Runtime_Configuration, Enum_ControlOpcode.Export_Configuration_to_File,
    Enum_ControlOpcode.Retrieve_Remote_Address_Stats, Enum_ControlOpcode.Retrieve_Ordered_List,
    Enum_ControlOpcode.Request_Client_Specific_Nonce,
})


def _wireshark_authenticated(count: int, response: bool, opcode: int) -> bool:
    """Whether ``dissect_ntp_ctrl`` reads an authenticator after a control message's
    data: in a request, or in a response of data to an Opcode of
    :data:`NTP_WIRESHARK_AUTH_OPCODES`."""
    return not response or bool(count and opcode in NTP_WIRESHARK_AUTH_OPCODES)


def _wireshark_padding(count: int, response: bool, opcode: int) -> int:  # pylint: disable=unused-argument
    """The octets of padding ``dissect_ntp_ctrl`` reads before an authenticator, to an
    eight-octet boundary from the message's first octet."""
    return -(NTP_CONTROL_HEADER_LENGTH + count) % NTP_WIRESHARK_CONTROL_ALIGN


#: Each site's verdicts, as :func:`~pcapkit.utilities.conformance.engine_verdict` reads them.
MIMIC_RULES = RuleSet(
    # The octets of padding before an authenticator, given the message's Count, Response bit and Opcode.
    Rule('padding', MimicEngine.WIRESHARK, _wireshark_padding, when=_wireshark_authenticated),
)
