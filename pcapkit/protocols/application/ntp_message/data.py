# -*- coding: utf-8 -*-
"""data models for NTP messages"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.ntp.extension_field import ExtensionField as Enum_ExtensionField
    from pcapkit.const.ntp.kiss_code import KissCode
    from pcapkit.const.ntp.leap_indicator import LeapIndicator
    from pcapkit.const.ntp.mode import Mode
    from pcapkit.const.ntp.reference_id import ReferenceID
    from pcapkit.corekit.ntp_timestamp import NTPTimestamp

__all__ = ['NTPMessage', 'ExtensionField']


@info_final
class ExtensionField(Data):
    """Data model for an NTPv4 extension field (:rfc:`7822#section-3`).

    .. versionadded:: 1.11.0

    """

    #: Field Type.
    type: 'Enum_ExtensionField'
    #: Length, of the whole field in octets.
    length: 'int'
    #: Value and Padding, the octets after the Length.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_ExtensionField', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class NTPMessage(Protocol):
    """Data model for an NTP message (:rfc:`5905#section-7.3`, :rfc:`1305`).

    .. versionadded:: 1.11.0

    """

    #: Leap Indicator.
    leap: 'LeapIndicator'
    #: Version Number.
    version: 'int'
    #: Mode.
    mode: 'Mode'
    #: Stratum.
    stratum: 'int'
    #: Poll, the log2 of seconds.
    poll: 'int'
    #: Precision, the log2 of seconds.
    precision: 'int'
    #: Root Delay, in seconds.
    root_delay: 'float'
    #: Root Dispersion, in seconds.
    root_dispersion: 'float'
    #: Reference ID, a reference identifier or a kiss code, an IPv4 address,
    #: or its four octets.
    reference_id: 'ReferenceID | KissCode | IPv4Address | bytes'
    #: Reference Timestamp.
    reference_timestamp: 'NTPTimestamp'
    #: Origin Timestamp.
    origin_timestamp: 'NTPTimestamp'
    #: Receive Timestamp.
    receive_timestamp: 'NTPTimestamp'
    #: Transmit Timestamp.
    transmit_timestamp: 'NTPTimestamp'

    if TYPE_CHECKING:
        #: Extension fields, present in an NTPv4 message, and in any where
        #: :data:`~pcapkit.utilities.config.MIMIC` names an engine reading them.
        extension_fields: 'tuple[ExtensionField, ...]'
        #: Key Identifier, present only with a MAC or an authenticator, as is
        #: :attr:`digest`.
        key_id: 'int'
        #: Message Digest, empty in a crypto-NAK.
        digest: 'bytes'

        def __init__(self, leap: 'LeapIndicator', version: 'int', mode: 'Mode', stratum: 'int', poll: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     precision: 'int', root_delay: 'float', root_dispersion: 'float',
                     reference_id: 'ReferenceID | KissCode | IPv4Address | bytes',
                     reference_timestamp: 'NTPTimestamp', origin_timestamp: 'NTPTimestamp',
                     receive_timestamp: 'NTPTimestamp', transmit_timestamp: 'NTPTimestamp') -> 'None': ...
