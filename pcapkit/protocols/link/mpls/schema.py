# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for the MPLS label stack

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import ForwardMatchField, PayloadField, SchemaField
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['MPLS', 'LabelEntry']

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class EntryType(TypedDict):
        """Type of an MPLS label stack entry."""

        #: Label.
        label: int
        #: Traffic Class.
        tc: int
        #: Bottom of Stack.
        s: int
        #: Time to Live.
        ttl: int


def label_stack_extent(pkt: dict[str, Any]) -> int:
    """Return the octets the label stack takes.

    The ``length`` of :attr:`MPLS.stack`: its entries up to and including the
    first with the S bit set, the bottom of the stack, which the network layer
    packet follows [:rfc:`3032#section-2.1`], read off :attr:`MPLS.probe`.

    Args:
        pkt: Packet unpacked schema.

    Returns:
        The octets of the entries through the bottom of the stack; those of one
        entry more than the probe holds where it holds no bottom, so the list
        reads short, or none where it holds no octet, which no entry could be
        zero-filled from; and ``-1``, the length of the value packed, where
        :attr:`MPLS.probe` was not given, as on a schema built from its fields.

    """
    probe = pkt.get('probe')
    if not isinstance(probe, bytes):
        return -1
    for offset in range(0, len(probe) - 2, 4):
        if probe[offset + 2] & 0x01:
            return offset + 4
    return (len(probe) // 4 + 1) * 4 if probe else 0


@schema_final
class LabelEntry(Schema):
    """Header schema for an MPLS label stack entry."""

    #: Label, Traffic Class, Bottom of Stack and Time to Live.
    entry: EntryType = BitField(
        length=4,
        namespace={
            'label': (0, 20),
            'tc': (20, 3),
            's': (23, 1),
            'ttl': (24, 8),
        },
    )

    if TYPE_CHECKING:
        def __init__(self, entry: EntryType) -> None: ...


@schema_final
class MPLS(Schema):
    """Header schema for an MPLS label stack."""

    #: The octets from here on, matched forward, which :attr:`stack` takes its
    #: length from.
    probe: bytes = ForwardMatchField(BytesField(length=lambda pkt: pkt['__length__']))
    #: Label stack entries, top first.
    stack: list[LabelEntry] = ListField(
        length=label_stack_extent,
        item_type=SchemaField(length=4, schema=LabelEntry),
    )
    #: Payload.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, stack: list[LabelEntry], payload: bytes | ProtocolBase | Schema) -> None: ...
