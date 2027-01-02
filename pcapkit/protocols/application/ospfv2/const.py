# -*- coding: utf-8 -*-
"""constants for OSPFv2 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ospf.packet import Packet as Enum_Packet

__all__ = ['OSPFV2_OPTIONS_OFFSET', 'OSPFV2_LLS_BIT']

#: The offset of the Options in the body of a Hello and of a Database Description
#: packet (:rfc:`2328#appendix-A.3.2`, :rfc:`2328#appendix-A.3.3`); no other packet
#: carries them.
OSPFV2_OPTIONS_OFFSET = {
    Enum_Packet.Hello: 6,
    Enum_Packet.Database_Description: 2,
}

#: The L-bit of the Options, set when an LLS data block follows (:rfc:`5613#section-2.1`).
OSPFV2_LLS_BIT = 0x10
