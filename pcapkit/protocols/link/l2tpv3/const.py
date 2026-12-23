# -*- coding: utf-8 -*-
"""constants for L2TPv3 messages

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = ['CONTROL_HEADER_LENGTH', 'LENGTH_BIT', 'SEQUENCE_BIT', 'CONTROL_RESERVED', 'DATA_RESERVED']

#: Octets of a control message's header with ``L`` and ``S`` set, from the ``T``
#: bit, which its Length counts from (:rfc:`3931#section-3.2.1`).
CONTROL_HEADER_LENGTH = 12

#: The ``L`` bit of a control message, whether its Length is present, in the
#: ``bits`` of the first word as :class:`~pcapkit.protocols.link.l2tpv3.schema.L2TPv3`
#: reads it.
LENGTH_BIT = 0x400

#: The ``S`` bit of a control message, whether its Ns and Nr are present, in the
#: ``bits`` of the first word as :class:`~pcapkit.protocols.link.l2tpv3.schema.L2TPv3`
#: reads it.
SEQUENCE_BIT = 0x080

#: Reserved bits of a control message's first word, in their on-wire positions.
CONTROL_RESERVED = 0x37F0

#: Reserved bits of a UDP data message's first word, in their on-wire positions.
DATA_RESERVED = 0x7FF0

#: Each site's verdicts on a message breaking a rule, ``{site: {engine: verdict}}``.
#: The sites are a control message's ``T``, ``L`` or ``S`` bit clear
#: (``'control_bits'``), and a data message's zero Session ID over UDP
#: (``'session_id'``). Wireshark reads each unchecked
#: (:file:`dissectors/packet-l2tp.c`), and DPKT and Scapy are as unset
#: (:ref:`mimic-mode-l2tpv3`).
_MIMIC_RULES = {
    'control_bits': {'wireshark': 'accept'},
    'session_id': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
