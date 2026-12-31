# -*- coding: utf-8 -*-
"""data models for OSPFv2 protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from pcapkit.const.ospf.authentication import Authentication
    from pcapkit.const.ospf.instance_id import InstanceID
    from pcapkit.const.ospf.packet import Packet
    from pcapkit.corekit.checksum.internet import ChecksumStatus

__all__ = ['OSPFv2', 'CryptographicAuthentication', 'ExtendedCryptographicAuthentication']


@info_final
class CryptographicAuthentication(Data):
    """Data model for OSPFv2 cryptographic authentication.

    .. versionadded:: 1.5.0

       Renamed from ``CrytographicAuthentication``, which
       :mod:`pcapkit.protocols.data` exported as
       ``OSPF_CrytographicAuthentication`` (:issue:`1090`).

    .. versionremoved:: 1.5.0

       ``CrytographicAuthentication`` and ``OSPF_CrytographicAuthentication``,
       with no alias (:issue:`1090`).

    .. versionchanged:: 1.8.1

       Moved here from ``pcapkit.protocols.application.ospf.data`` (:issue:`3105`).

    """

    #: The two reserved octets, as captured.
    reserved: 'bytes'
    #: Key ID.
    key_id: 'int'
    #: Authentication data length.
    len: 'int'
    #: Cryptographic sequence number.
    seq: 'int'

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', key_id: 'int', len: 'int', seq: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class ExtendedCryptographicAuthentication(Data):
    """Data model for OSPFv2 cryptographic authentication with extended sequence
    numbers (:rfc:`7474#section-3`).

    .. versionadded:: 1.13.0

    """

    #: The three reserved octets, as captured.
    reserved: 'bytes'
    #: Authentication data length, the sequence number's 8 octets included.
    len: 'int'
    #: Key ID.
    key_id: 'int'

    if TYPE_CHECKING:
        #: Sequence number, the 8 octets after the packet (:rfc:`7474#section-2`), which
        #: hold the boot count and then the packet counter. Present only where the
        #: authentication data length and the trailer hold them.
        seq: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
        def __init__(self, reserved: 'bytes', len: 'int', key_id: 'int') -> 'None': ...


@info_final
class OSPFv2(Protocol):
    """Data model for OSPFv2 packet (:rfc:`2328#appendix-A.3.1`, :rfc:`6549#section-2`).

    .. versionadded:: 1.8.1

       Renamed from ``OSPF`` in ``pcapkit.protocols.application.ospf.data``
       (:issue:`3105`).

    .. versionchanged:: 1.13.0

       Holds the Instance ID, and :attr:`autype` in 8 bits, but where
       :ref:`mimic-mode-ospfv2` reads a 16-bit AuType (:issue:`4430`), the
       Instance ID as an :class:`~pcapkit.const.ospf.instance_id.InstanceID`
       member (:issue:`4440`).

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
    #: Authentication type.
    autype: 'Authentication'

    if TYPE_CHECKING:
        #: Instance ID (:rfc:`6549#section-2`), absent where :ref:`mimic-mode-ospfv2`
        #: reads its octet as the high octet of a 16-bit :attr:`autype`.
        instance_id: 'InstanceID'
        #: Authentication.
        auth: 'bytes | CryptographicAuthentication | ExtendedCryptographicAuthentication'
        #: Octets captured past the Packet Length, present only when there are
        #: any.
        trailer: 'bytes'
        #: Outcome of verifying :attr:`chksum`, present only for version 2 when
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` is on.
        checksum_status: 'ChecksumStatus'

        def __init__(self, version: 'int', type: 'Packet', len: 'int', router_id: 'IPv4Address',
                     area_id: 'IPv4Address', chksum: 'bytes', autype: 'Authentication') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument,line-too-long,multiple-statements,redefined-builtin
