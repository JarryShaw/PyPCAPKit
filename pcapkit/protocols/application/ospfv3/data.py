# -*- coding: utf-8 -*-
"""data models for OSPFv3 protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.ospf.packet import Packet
    from pcapkit.const.ospf.v3_instance_id import V3InstanceID
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['OSPFv3']


@info_final
class OSPFv3(Protocol):
    """Data model for OSPFv3 packet (:rfc:`5340#appendix-A.3.1`).

    .. versionadded:: 1.8.1

    .. versionchanged:: 1.13.0

       Holds the Instance ID as a
       :class:`~pcapkit.const.ospf.v3_instance_id.V3InstanceID` member, where it was an
       :class:`int`, so a dumper writes the member and ``repr`` shows it; it still
       compares equal to its code and builds the same octet (:issue:`4450`).

    """

    #: Version number.
    version: 'int'
    #: Type.
    type: 'Packet'
    #: Packet length (header included).
    len: 'int'
    #: Router ID.
    router_id: 'IPv4Address'
    #: Area ID.
    area_id: 'IPv4Address'
    #: Checksum.
    chksum: 'bytes'
    #: Instance ID (:rfc:`5838#section-2.1`).
    instance_id: 'V3InstanceID'
    #: The reserved octet, as captured.
    reserved: 'bytes'

    if TYPE_CHECKING:
        #: Octets captured past the Packet Length, present only when there are
        #: any.
        trailer: 'bytes'
        #: Outcome of verifying :attr:`chksum`, present only when an IP layer
        #: carries the packet and :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
        #: is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', type: 'Packet', len: 'int', router_id: 'IPv4Address',
                     area_id: 'IPv4Address', chksum: 'bytes', instance_id: 'V3InstanceID', reserved: 'bytes') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument,line-too-long,multiple-statements,redefined-builtin
