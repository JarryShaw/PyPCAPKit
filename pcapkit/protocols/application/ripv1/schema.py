# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RIPv1 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.const.rip.address_family import AddressFamily as Enum_AddressFamily
from pcapkit.const.rip.command import Command as Enum_Command
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField, SchemaField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.rip.const import (RIP_ENTRY_LENGTH, RIP_EXTENSION_LENGTH,
                                                     RIP_TRIGGER_COMMANDS, RIP_UPDATE_COMMANDS,
                                                     RIP_UPDATE_REQUEST)
from pcapkit.protocols.application.rip.schema import (Trigger, Update, UpdateRequest,
                                                      rip_entries_length, rip_route)
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['RIPv1', 'Entry']

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Optional

    from pcapkit.protocols.protocol import ProtocolBase


@schema_final
class Entry(Schema):
    """Header schema for a RIPv1 entry, 20 octets (:rfc:`1058#section-3.1`).

    An entry of a family other than IP and Unspecified holds its 18 octets after
    the Address Family Identifier as captured.

    """

    #: Address Family Identifier.
    afi: 'Enum_AddressFamily' = EnumField(length=2, namespace=Enum_AddressFamily)
    #: Must be zero.
    reserved_1: 'int' = ConditionalField(UInt16Field(), rip_route)
    #: IPv4 address.
    address: 'IPv4Address' = ConditionalField(IPv4AddressField(), rip_route)
    #: Must be zero.
    reserved_2: 'int' = ConditionalField(UInt32Field(), rip_route)
    #: Must be zero.
    reserved_3: 'int' = ConditionalField(UInt32Field(), rip_route)
    #: Metric.
    metric: 'int' = ConditionalField(UInt32Field(), rip_route)
    #: The octets after the Address Family Identifier of another family.
    value: 'bytes' = ConditionalField(BytesField(length=RIP_ENTRY_LENGTH - 2),
                                      lambda pkt: not rip_route(pkt))

    if TYPE_CHECKING:
        def __init__(self, afi: 'Enum_AddressFamily | int', reserved_1: 'Optional[int]' = None,
                     address: 'Optional[IPv4Address | bytes | str | int]' = None,
                     reserved_2: 'Optional[int]' = None, reserved_3: 'Optional[int]' = None,
                     metric: 'Optional[int]' = None, value: 'Optional[bytes]' = None) -> 'None': ...


@schema_final
class RIPv1(Schema):
    """Header schema for a RIPv1 message (:rfc:`1058#section-3.1`), with the headers
    a triggered message of :rfc:`1582` Section 3 and an update message of :rfc:`2091`
    Section 5 add.

    """

    #: Command.
    command: 'Enum_Command' = EnumField(length=1, namespace=Enum_Command)
    #: Version.
    version: 'int' = UInt8Field()
    #: Must be zero.
    reserved: 'int' = UInt16Field()
    #: The header of a Triggered Response or Triggered Acknowledgement.
    trigger: 'Trigger' = ConditionalField(
        SchemaField(length=RIP_EXTENSION_LENGTH, schema=Trigger),
        lambda pkt: pkt['command'] in RIP_TRIGGER_COMMANDS,
    )
    #: The header of an Update Request.
    update_request: 'UpdateRequest' = ConditionalField(
        SchemaField(length=RIP_EXTENSION_LENGTH, schema=UpdateRequest),
        lambda pkt: pkt['command'] == RIP_UPDATE_REQUEST,
    )
    #: The header of an Update Response or Update Acknowledge.
    update: 'Update' = ConditionalField(
        SchemaField(length=RIP_EXTENSION_LENGTH, schema=Update),
        lambda pkt: pkt['command'] in RIP_UPDATE_COMMANDS,
    )
    #: Entries.
    entries: 'list[Entry]' = ListField(length=rip_entries_length,
                                       item_type=SchemaField(length=RIP_ENTRY_LENGTH, schema=Entry))
    #: Octets past the message its command gives.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, command: 'Enum_Command | int', version: 'int', reserved: 'int',
                     trigger: 'Optional[Trigger]', update_request: 'Optional[UpdateRequest]',
                     update: 'Optional[Update]', entries: 'list[Entry]',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...
