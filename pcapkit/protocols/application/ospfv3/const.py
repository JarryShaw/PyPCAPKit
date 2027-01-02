# -*- coding: utf-8 -*-
"""constants for OSPFv3 protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.const.ospf.packet import Packet as Enum_Packet

__all__ = ['OSPFV3_OPTIONS_OFFSET', 'OSPFV3_LLS_BIT', 'OSPFV3_AT_BIT']

#: The offset of the 24-bit Options in the body of a Hello and of a Database
#: Description packet (:rfc:`5340#appendix-A.3.2`, :rfc:`5340#appendix-A.3.3`); no
#: other packet carries them.
OSPFV3_OPTIONS_OFFSET = {
    Enum_Packet.Hello: 5,
    Enum_Packet.Database_Description: 1,
}

#: The L-bit of the Options, set when an LLS data block follows (:rfc:`5613#section-2.1`).
OSPFV3_LLS_BIT = 0x000200

#: The AT-bit of the Options, set when an Authentication Trailer follows
#: (:rfc:`7166#section-2.1`).
OSPFV3_AT_BIT = 0x000400
