# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for NTP messages"""

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.numbers import UInt8Field, UInt32Field, UInt64Field
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = ['NTPMessage']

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


@schema_final
class NTPMessage(Schema):
    """Header schema for an NTP message, 48 octets (:rfc:`5905#section-7.3`), and the
    octets after it.

    .. versionadded:: 1.11.0

    """

    #: Leap Indicator, Version Number and Mode.
    flags: 'Flags' = BitField(length=1, namespace={
        'li': (0, 2),
        'vn': (2, 3),
        'mode': (5, 3),
    })
    #: Stratum.
    stratum: 'int' = UInt8Field(default=0)
    #: Poll, the log2 of seconds, a signed octet.
    poll: 'int' = UInt8Field(default=0)
    #: Precision, the log2 of seconds, a signed octet.
    precision: 'int' = UInt8Field(default=0)
    #: Root Delay, in units of 2\ :sup:`-16` second.
    root_delay: 'int' = UInt32Field(default=0)
    #: Root Dispersion, in units of 2\ :sup:`-16` second.
    root_dispersion: 'int' = UInt32Field(default=0)
    #: Reference ID.
    reference_id: 'bytes' = BytesField(length=4, default=bytes(4))
    #: Reference Timestamp.
    reference_timestamp: 'int' = UInt64Field(default=0)
    #: Origin Timestamp.
    origin_timestamp: 'int' = UInt64Field(default=0)
    #: Receive Timestamp.
    receive_timestamp: 'int' = UInt64Field(default=0)
    #: Transmit Timestamp.
    transmit_timestamp: 'int' = UInt64Field(default=0)
    # NOTE: Not an Extent: no Length bounds a message, which ends in optional blocks (RFC 7822) (#4323).
    #: The octets after the header to the end of the datagram, holding extension
    #: fields and a MAC, or an authenticator.
    trailer: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, flags: 'Flags', stratum: 'int', poll: 'int', precision: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     root_delay: 'int', root_dispersion: 'int', reference_id: 'bytes',
                     reference_timestamp: 'int', origin_timestamp: 'int', receive_timestamp: 'int',
                     transmit_timestamp: 'int', trailer: 'bytes') -> 'None': ...
