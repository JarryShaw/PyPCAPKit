# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RADIUS protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.radius.code import Code as Enum_Code
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.misc import PayloadField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.schema.short_read import carry_cut
from pcapkit.protocols.application.radius.const import (RADIUS_AUTHENTICATOR_LENGTH,
                                                        RADIUS_HEADER_LENGTH)
from pcapkit.protocols.application.radius.mimic import MIMIC_RULES
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.conformance import Verdict, engine_verdict

__all__ = ['RADIUS']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase


def radius_attributes_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the :attr:`RADIUS.attributes` field.

    Args:
        pkt: Packet data.

    Returns:
        What the Length field leaves past the header; ``0`` for a Length short
        of it.

    """
    return max(pkt['length'] - RADIUS_HEADER_LENGTH, 0)


#: The octets past the Length, all of the trailer, which are padding
#: (:rfc:`2865#section-3`).
PADDING = TrailerBlock('padding', lambda pkt: True, lambda pkt, block: len(block))


@schema_final
class RADIUS(Schema):
    """Header schema for RADIUS packets."""

    #: Code.
    code: 'Enum_Code' = EnumField(length=1, namespace=Enum_Code)
    #: Identifier.
    identifier: 'int' = UInt8Field()
    #: Length of the packet, the header included.
    length: 'int' = UInt16Field()
    #: Authenticator.
    authenticator: 'bytes' = BytesField(length=RADIUS_AUTHENTICATOR_LENGTH)
    #: Attributes.
    attributes: 'bytes' = BytesField(length=radius_attributes_length)
    #: Payload, which is empty, as the packet ends with its attributes.
    payload: 'bytes' = PayloadField(length=lambda pkt: 0)
    #: Octets captured past the Length field, which :rfc:`2865#section-3`
    #: treats as padding.
    trailer: 'bytes' = Extent('length', Covers.PACKET, RADIUS_HEADER_LENGTH, trailing=(PADDING,))

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: Packet data.

        Where the ``'cut'`` site of
        :data:`~pcapkit.protocols.application.radius.mimic.MIMIC_RULES` accepts,
        the packet is read as ending with the data, through
        :func:`~pcapkit.corekit.schema.short_read.carry_cut`: a Length past its
        datagram is a cut there, and the fields past it do not warn of an overrun.

        """
        if engine_verdict(MIMIC_RULES.cut) == Verdict.ACCEPT:
            carry_cut(packet)

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code | int', identifier: 'int', length: 'int', authenticator: 'bytes',
                     attributes: 'bytes', payload: 'bytes | ProtocolBase | Schema' = b'',
                     trailer: 'bytes' = b'') -> 'None': ...
