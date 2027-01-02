# -*- coding: utf-8 -*-
"""constants for L2TPv3 messages

.. versionadded:: 1.12.0

"""
from __future__ import annotations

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

