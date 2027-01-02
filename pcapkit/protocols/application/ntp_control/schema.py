# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for NTP control messages"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.numbers import UInt16Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['NTPControl']

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing import TypedDict

    class Flags(TypedDict):
        """Leap Indicator, Version Number and Mode, the first octet."""

        #: Leap Indicator.
        li: int
        #: Version Number.
        vn: int
        #: Mode.
        mode: int

    class ControlFlags(TypedDict):
        """Response, Error and More bits and the Opcode, the second octet."""

        #: Response bit.
        response: int
        #: Error bit.
        error: int
        #: More bit.
        more: int
        #: Opcode.
        opcode: int


@schema_final
class NTPControl(Schema):
    """Header schema for an NTP control message, 12 octets (:rfc:`9327#section-2`), and
    the octets after it.

    .. versionadded:: 1.11.0

    """

    #: Leap Indicator, Version Number and Mode.
    flags: Flags = BitField(length=1, namespace={
        'li': (0, 2),
        'vn': (2, 3),
        'mode': (5, 3),
    })
    #: Response, Error and More bits and the Opcode.
    control: ControlFlags = BitField(length=1, namespace={
        'response': (0, 1),
        'error': (1, 1),
        'more': (2, 1),
        'opcode': (3, 5),
    })
    #: Sequence Number.
    sequence: int = UInt16Field(default=0)
    #: Status.
    status: int = UInt16Field(default=0)
    #: Association ID.
    association_id: int = UInt16Field(default=0)
    #: Offset.
    offset: int = UInt16Field(default=0)
    #: Count.
    count: int = UInt16Field(default=0)
    # NOTE: Not an Extent: the Count covers only the data, not the padding or authenticator (#4323).
    #: The octets after the header to the end of the datagram, holding the data, the
    #: padding and an authenticator.
    trailer: bytes = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, flags: Flags, control: ControlFlags, sequence: int, status: int,  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     association_id: int, offset: int, count: int, trailer: bytes) -> None: ...
