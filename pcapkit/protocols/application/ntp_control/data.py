# -*- coding: utf-8 -*-
"""data models for NTP control messages"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.ntp.control_opcode import ControlOpcode
    from pcapkit.const.ntp.leap_indicator import LeapIndicator
    from pcapkit.const.ntp.mode import Mode

__all__ = ['NTPControl']


@info_final
class NTPControl(Protocol):
    """Data model for an NTP control message (:rfc:`9327#section-2`).

    .. versionadded:: 1.11.0

    """

    #: Leap Indicator.
    leap: 'LeapIndicator'
    #: Version Number.
    version: 'int'
    #: Mode.
    mode: 'Mode'
    #: Response bit.
    response: 'bool'
    #: Error bit.
    error: 'bool'
    #: More bit.
    more: 'bool'
    #: Opcode.
    opcode: 'ControlOpcode'
    #: Sequence Number.
    sequence: 'int'
    #: Status, its word kept as captured.
    status: 'int'
    #: Association ID.
    association_id: 'int'
    #: Offset.
    offset: 'int'
    #: Count, of the data octets.
    count: 'int'
    #: Data.
    data: 'bytes'
    #: Padding.
    padding: 'bytes'

    if TYPE_CHECKING:
        #: Key Identifier, present only with an authenticator, as is :attr:`digest`.
        key_id: 'int'
        #: Message Digest.
        digest: 'bytes'

        def __init__(self, leap: 'LeapIndicator', version: 'int', mode: 'Mode', response: 'bool',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     error: 'bool', more: 'bool', opcode: 'ControlOpcode', sequence: 'int', status: 'int',
                     association_id: 'int', offset: 'int', count: 'int', data: 'bytes',
                     padding: 'bytes') -> 'None': ...
