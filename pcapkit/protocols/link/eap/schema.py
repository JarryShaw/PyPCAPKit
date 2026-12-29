# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for Extensible Authentication Protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.eap.code import Code as Enum_Code
from pcapkit.const.eap.method_type import MethodType as Enum_MethodType
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['EAP']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


def eap_has_type(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the packet carries the :attr:`EAP.type` field.

    Args:
        pkt: Packet data.

    Returns:
        Whether the packet is a Request or a Response whose Length reaches the
        Type field (:rfc:`3748#section-4.1`).

    """
    return pkt['code'] in (Enum_Code.Request, Enum_Code.Response) and pkt['length'] >= 5


def eap_data_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`EAP.data` field.

    Args:
        pkt: Packet data.

    Returns:
        What the Length field leaves past the Code, Identifier and Length
        fields, and the Type field where there is one; ``0`` for a Length short
        of them.

    """
    return max(pkt['length'] - (5 if eap_has_type(pkt) else 4), 0)


#: The octets outside the Length, all of the trailer, which are data link layer
#: padding (:rfc:`3748#section-4`).
PADDING = TrailerBlock('padding', lambda pkt: True, lambda pkt, block: len(block))


@schema_final
class EAP(Schema):
    """Header schema for EAP packets."""

    #: Code.
    code: 'Enum_Code' = EnumField(length=1, namespace=Enum_Code)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length of the packet, the header included.
    length: 'int' = UInt16Field()
    #: Type, of a Request or a Response.
    type: 'Optional[Enum_MethodType]' = ConditionalField(
        EnumField(length=1, namespace=Enum_MethodType),
        eap_has_type,
    )
    #: Type-Data of a Request or a Response; the Data of any other packet.
    data: 'bytes' = BytesField(length=eap_data_length)
    #: Payload, which is empty, as the packet ends with its data.
    payload: 'bytes' = PayloadField(length=lambda pkt: 0)
    #: Octets captured past the Length field, which :rfc:`3748#section-4` treats
    #: as data link layer padding.
    trailer: 'bytes' = Extent('length', Covers.PACKET, 4, trailing=(PADDING,))

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code | int', identifier: 'int', length: 'int',  # pylint: disable=redefined-builtin
                     type: 'Optional[Enum_MethodType | int]', data: 'bytes',
                     payload: 'bytes | ProtocolBase | Schema' = b'', trailer: 'bytes' = b'') -> 'None': ...
