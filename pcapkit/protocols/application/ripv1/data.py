# -*- coding: utf-8 -*-
"""data models for RIPv1 protocol

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.rip.address_family import AddressFamily
    from pcapkit.const.rip.command import Command
    from pcapkit.protocols.application.rip.data import Trigger, Update, UpdateRequest

__all__ = ['RIPv1', 'Entry', 'OtherEntry']


@info_final
class Entry(Data):
    """Data model for a RIPv1 entry of the IP or the Unspecified family
    (:rfc:`1058#section-3.1`)."""

    #: Address Family Identifier.
    afi: 'AddressFamily'
    #: Must be zero, the two octets after the Address Family Identifier.
    reserved_1: 'int'
    #: IPv4 address.
    address: 'IPv4Address'
    #: Must be zero, the four octets after the address.
    reserved_2: 'int'
    #: Must be zero, the next four.
    reserved_3: 'int'
    #: Metric.
    metric: 'int'

    if TYPE_CHECKING:
        def __init__(self, afi: 'AddressFamily', reserved_1: 'int', address: 'IPv4Address', reserved_2: 'int',
                     reserved_3: 'int', metric: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class OtherEntry(Data):
    """Data model for a RIPv1 entry of another family, which a router skips
    (:rfc:`1058#section-3.1`)."""

    #: Address Family Identifier.
    afi: 'AddressFamily'
    #: The 18 octets after it, as captured.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, afi: 'AddressFamily', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class RIPv1(Protocol):
    """Data model for a RIPv1 message (:rfc:`1058#section-3.1`)."""

    #: Command.
    command: 'Command'
    #: Version, ``1``, or one over ``2``, read alike (:rfc:`1058#section-3.4`).
    version: 'int'
    #: Must be zero, the two octets after the Version.
    reserved: 'int'
    #: Entries.
    entries: 'tuple[Entry | OtherEntry, ...]'

    if TYPE_CHECKING:
        #: The header of a Triggered Response or Triggered Acknowledgement, present
        #: only for those (:rfc:`1582` Section 3).
        trigger: 'Trigger'
        #: The header of an Update Request, present only for one (:rfc:`2091`
        #: Section 5.1).
        update_request: 'UpdateRequest'
        #: The header of an Update Response or Update Acknowledge, present only for
        #: those (:rfc:`2091` Section 5.1).
        update: 'Update'

        def __init__(self, command: 'Command', version: 'int', reserved: 'int',
                     entries: 'tuple[Entry | OtherEntry, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
