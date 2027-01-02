# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for the Transportation Transport protocol

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.misc import ConditionalField, ForwardMatchField, PayloadField
from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.protocols.transport.t2.const import T2_AID_PORTS, T2_AID_SNMP_TRAP, T2_IMPLICIT_PORT

__all__ = ['T2']

if TYPE_CHECKING:
    from typing import Optional

    from pcapkit.protocols.protocol import ProtocolBase


def t2_aid_opens_pdu(aid: int) -> bool:
    """Return whether an Application Identifier is the upper layer PDU's first octet.

    Args:
        aid: Application Identifier.

    Returns:
        Whether ``aid`` is that of an SNMP or STMP message, which opens the
        message (NTCIP 2201 v01.15 section 2.2.4).

    """
    return aid in T2_IMPLICIT_PORT and aid != T2_AID_SNMP_TRAP


@schema_final
class T2(Schema):
    """Header schema for T2 PDU."""

    #: Application Identifier, matched forward.
    test: int = ForwardMatchField(UInt8Field())
    #: Application Identifier, where it is no octet of the upper layer PDU.
    aid: Optional[int] = ConditionalField(UInt8Field(), lambda pkt: not t2_aid_opens_pdu(pkt['test']))
    #: Source Port.
    srcport: Optional[int] = ConditionalField(UInt16Field(), lambda pkt: pkt['test'] == T2_AID_PORTS)
    #: Destination Port.
    dstport: Optional[int] = ConditionalField(UInt16Field(), lambda pkt: pkt['test'] == T2_AID_PORTS)
    #: Payload, the upper layer PDU.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, test: int, aid: Optional[int], srcport: Optional[int],
                     dstport: Optional[int], payload: bytes | Schema | ProtocolBase) -> None: ...
