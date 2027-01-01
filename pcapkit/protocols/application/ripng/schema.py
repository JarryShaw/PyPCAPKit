# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RIPng protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.rip.ripng_command import RIPngCommand as Enum_RIPngCommand
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv6AddressField
from pcapkit.corekit.fields.misc import PayloadField, SchemaField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field
from pcapkit.protocols.application.rip.const import RIP_ENTRY_LENGTH
from pcapkit.protocols.application.ripng.const import RIPNG_COMMANDS
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['RIPng', 'RTE']

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase


def ripng_entries_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of :attr:`RIPng.entries`.

    Args:
        pkt: Packet data.

    Returns:
        The octets left, rounded up to a whole number of 20-octet route table
        entries, for a Request or a Response; ``0`` for another command, which has no format
        (:rfc:`2080#section-2.1`). An entry the data ends inside is the short
        read's.

    """
    if pkt['command'] not in RIPNG_COMMANDS:
        return 0
    return -(-max(pkt['__length__'], 0) // RIP_ENTRY_LENGTH) * RIP_ENTRY_LENGTH


@schema_final
class RTE(Schema):
    """Header schema for a RIPng route table entry, 20 octets
    (:rfc:`2080#section-2.1`), a next hop one among them (:rfc:`2080#section-2.1.1`).

    """

    #: IPv6 prefix, or next hop address.
    prefix: 'IPv6Address' = IPv6AddressField()
    #: Route Tag.
    route_tag: 'int' = UInt16Field()
    #: Prefix Length.
    prefix_len: 'int' = UInt8Field()
    #: Metric.
    metric: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, prefix: 'IPv6Address | bytes | str | int', route_tag: 'int', prefix_len: 'int',
                     metric: 'int') -> 'None': ...


@schema_final
class RIPng(Schema):
    """Header schema for a RIPng message (:rfc:`2080#section-2.1`)."""

    #: Command.
    command: 'Enum_RIPngCommand' = EnumField(length=1, namespace=Enum_RIPngCommand)
    #: Version.
    version: 'int' = UInt8Field()
    #: Must be zero.
    reserved: 'int' = UInt16Field()
    #: Route table entries.
    entries: 'list[RTE]' = ListField(length=ripng_entries_length,
                                     item_type=SchemaField(length=RIP_ENTRY_LENGTH, schema=RTE))
    #: Octets past the message its command gives.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, command: 'Enum_RIPngCommand | int', version: 'int', reserved: 'int',
                     entries: 'list[RTE]', payload: 'bytes | ProtocolBase | Schema') -> 'None': ...
