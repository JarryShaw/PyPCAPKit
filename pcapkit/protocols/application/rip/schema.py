# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for RIP protocol family

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.numbers import NumberField, UInt8Field, UInt16Field
from pcapkit.protocols.application.rip.const import (RIP_ENTRY_COMMANDS, RIP_ENTRY_LENGTH,
                                                     RIP_IP_FAMILIES)
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['Trigger', 'UpdateRequest', 'Update']

if TYPE_CHECKING:
    from typing import Any


def rip_route(pkt: 'dict[str, Any]') -> 'bool':
    """Test function for the route fields of an entry: whether its family's is an
    IPv4 route, as IP's and Unspecified's are (:rfc:`1058#section-3.1`).

    Args:
        pkt: Packet data.

    Returns:
        Whether the entry's Address Family Identifier is ``0`` or ``2``.

    """
    return pkt['afi'] in RIP_IP_FAMILIES


def rip_entries_length(pkt: 'dict[str, Any]') -> 'int':
    """Length of the entries of a RIPv1 or RIPv2 message without cryptographic
    authentication.

    Args:
        pkt: Packet data.

    Returns:
        The octets left, rounded up to a whole number of 20-octet entries, for a command
        carrying entries; ``0`` for another. An entry the data ends inside is the
        short read's.

    """
    if pkt['command'] not in RIP_ENTRY_COMMANDS:
        return 0
    return -(-max(pkt['__length__'], 0) // RIP_ENTRY_LENGTH) * RIP_ENTRY_LENGTH


@schema_final
class Trigger(Schema):
    """Header schema for the octets a Triggered Response or Triggered
    Acknowledgement adds to the header of RIPv1 and RIPv2 (:rfc:`1582` Section 3).

    """

    #: Sequence Number.
    sequence: 'int' = UInt16Field()
    #: Fragment Number.
    fragment: 'int' = UInt8Field()
    #: Number of Fragments.
    fragments: 'int' = UInt8Field()

    if TYPE_CHECKING:
        def __init__(self, sequence: 'int', fragment: 'int', fragments: 'int') -> 'None': ...


@schema_final
class UpdateRequest(Schema):
    """Header schema for the octets an Update Request adds to the header of
    RIPv1 and RIPv2 (:rfc:`2091` Section 5.1).

    """

    #: Version of the update header.
    version: 'int' = UInt8Field()
    #: Must be zero.
    reserved: 'int' = NumberField(length=3, signed=False)

    if TYPE_CHECKING:
        def __init__(self, version: 'int', reserved: 'int') -> 'None': ...


@schema_final
class Update(Schema):
    """Header schema for the octets an Update Response or Update Acknowledge adds
    to the header of RIPv1 and RIPv2 (:rfc:`2091` Section 5.1).

    """

    #: Version of the update header.
    version: 'int' = UInt8Field()
    #: Flush flag.
    flush: 'int' = UInt8Field()
    #: Sequence Number.
    sequence: 'int' = UInt16Field()

    if TYPE_CHECKING:
        def __init__(self, version: 'int', flush: 'int', sequence: 'int') -> 'None': ...
