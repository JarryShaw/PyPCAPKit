# -*- coding: utf-8 -*-
"""OSPFv3 - Open Shortest Path First version 3
=================================================

.. module:: pcapkit.protocols.application.ospfv3.protocol

:mod:`pcapkit.protocols.application.ospfv3.protocol` holds
:class:`~pcapkit.protocols.application.ospfv3.protocol.OSPFv3`, the extractor for
OSPF for IPv6 (OSPFv3) [:rfc:`5340`], whose 16-octet header
(:rfc:`5340#appendix-A.3.1`) has its Instance ID at the octet OSPFv2's sits at
(:rfc:`6549#section-2`), taking a registry of its own (:rfc:`5838#section-2.1`), then a
reserved octet in place of OSPFv2's AuType, and no Authentication:

.. table::

   ====== ===== ==================== ===============================
   Octets Bits  Name                 Description
   ====== ===== ==================== ===============================
   0          0 ``ospf.version``     Version Number
   ------ ----- -------------------- -------------------------------
   1          8 ``ospf.type``        Type
   ------ ----- -------------------- -------------------------------
   2         16 ``ospf.len``         Packet Length (header included)
   ------ ----- -------------------- -------------------------------
   4         32 ``ospf.router_id``   Router ID
   ------ ----- -------------------- -------------------------------
   8         64 ``ospf.area_id``     Area ID
   ------ ----- -------------------- -------------------------------
   12        96 ``ospf.chksum``      Checksum
   ------ ----- -------------------- -------------------------------
   14       112 ``ospf.instance_id`` Instance ID
   ------ ----- -------------------- -------------------------------
   15       120 ``ospf.reserved``    Reserved
   ====== ===== ==================== ===============================

.. versionadded:: 1.8.1

"""
from typing import TYPE_CHECKING

from pcapkit.const.ospf.packet import Packet as Enum_Packet
from pcapkit.const.ospf.v3_instance_id import V3InstanceID as Enum_V3InstanceID
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import Checksum, Context, Cover, compute_declared, no_ipv6_pseudo
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.application.ospf.protocol import OSPF
from pcapkit.protocols.application.ospfv3.data import OSPFv3 as Data_OSPFv3
from pcapkit.protocols.application.ospfv3.mimic import MIMIC_RULES
from pcapkit.protocols.application.ospfv3.schema import OSPFv3 as Schema_OSPFv3
from pcapkit.utilities.conformance import engine_verdict
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Literal, Optional

    from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['OSPFv3']


def _read_cover(layer: 'OSPFv3', octets: 'bytes', schema: 'Schema_OSPFv3',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The packet, to its Packet Length, behind the IPv6 pseudo-header
        carrying that length (:rfc:`5340#appendix-A.3.1`); or
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
        where :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` has it.

    """
    if no_ipv6_pseudo(context, verdict=engine_verdict(MIMIC_RULES.ipv4_pseudo)):
        return ChecksumStatus.NO_PSEUDO_HEADER
    end = max(schema.length, 16)
    return Cover(octets, {'length': end, 'prefix': context.prefix(end)})


def _make_cover(layer: 'OSPFv3', octets: 'bytes', schema: 'Schema_OSPFv3',  # pylint: disable=unused-argument
                context: 'Context') -> 'Optional[Cover]':
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the header built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The packet, as :func:`_read_cover` gives it, or :data:`None` where
        :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` has it.

    """
    if no_ipv6_pseudo(context, verdict=engine_verdict(MIMIC_RULES.ipv4_pseudo)):
        return None
    end = max(schema.length, 16)
    return Cover(octets[:end], {'prefix': context.prefix(end)})


class OSPFv3(OSPF[Data_OSPFv3, Schema_OSPFv3],
             schema=Schema_OSPFv3, data=Data_OSPFv3):
    """This class implements OSPF for IPv6 (OSPF version 3).

    Its checksum covers the packet, to its Packet Length, behind the IPv6
    pseudo-header carrying that length (:rfc:`5340#appendix-A.3.1`), so the
    IPv6 layer carrying it verifies and computes it; under IPv4 it is neither,
    unless :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

    .. versionadded:: 1.8.1

    .. versionchanged:: 1.13.0

       The checksum is declared as :attr:`__checksum__`, verified under
       :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` as ``checksum_status``
       and computed under :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`,
       where it was neither (:issue:`3950`).

       Behind IPv4, under :data:`~pcapkit.utilities.config.MIMIC`
       ``'wireshark'``, the checksum is verified and computed over the IPv4
       pseudo-header, where it was neither, as ``dissect_ospf`` sums the IPv4
       addresses in place of IPv6's (:issue:`4175`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the packet declares, over the IPv6 pseudo-header.
    __checksum__ = Checksum(field='checksum', pseudo=True, read=_read_cover, make=_make_cover)

    #: Whether :meth:`make` left the checksum for the enclosing IP layer to
    #: compute, see :mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol`.
    _checksum_pending = False

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'Literal[16]':
        """Header length of current protocol."""
        return 16

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["OSPFv3"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member.

        """
        return ('OSPFv3',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_OSPFv3':
        """Read OSPF for IPv6.

        Structure of OSPFv3 header [:rfc:`5340`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Version #   |     Type      |         Packet length         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Router ID                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Area ID                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Checksum             |  Instance ID  |      0        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version is not 3.

        Warns:
            TrailerWarning: For octets past the Packet Length, its LLS data block
                and Authentication Trailer, but zero pad within ``padded_to``.

        .. versionchanged:: 1.13.0

           Warns of octets past the Packet Length, its LLS data block and
           Authentication Trailer, as
           :class:`~pcapkit.utilities.warnings.TrailerWarning` (:issue:`4323`).

        """
        schema = self.__header__
        if not cut_on_its_own(schema, 'version') and schema.version != 3:
            raise ProtocolError(f'OSPFv3: invalid version: {schema.version}')

        # Set before _decode_next_layer below, which reads self.alias.
        self._version = schema.version

        ospf = Data_OSPFv3(
            version=schema.version,
            type=schema.type,
            len=schema.length,
            router_id=schema.router_id,
            area_id=schema.area_id,
            chksum=schema.checksum,
            instance_id=schema.instance_id,
            reserved=schema.reserved,
        )
        length = schema.length if schema.length else (length or len(self))

        # NOTE: Octets past the Packet Length belong to this layer, as its length
        # leaves them out, and are rebuilt as captured (#1455).
        keep_trailer(schema, ospf, alias=self.alias, length='Packet Length', padded_to=kwargs.get('padded_to'))

        # NOTE: The body is handed on at octet 16, on the -1 sentinel, as for OSPFv2 (#3105).
        return self._decode_next_layer(ospf, -1, length - self.length)

    def make(self, *,
             version: 'int' = 3,
             type: 'Enum_Packet | int' = Enum_Packet.Hello,
             packet_length: 'Optional[int]' = None,
             router_id: 'IPv4Address | str | bytes' = '0.0.0.0',  # nosec: B104
             area_id: 'IPv4Address | str | bytes' = '0.0.0.0',  # nosec: B104
             checksum: 'Optional[bytes]' = None,
             instance_id: 'Enum_V3InstanceID | int' = Enum_V3InstanceID.Base_IPv6_Unicast_AF,
             reserved: 'bytes' = b'\x00',
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             pseudo: 'Optional[IP_Pseudo]' = None,
             **kwargs: 'Any') -> 'Schema_OSPFv3':
        """Make (construct) packet data.

        Args:
            version: OSPF version number, ``3``.
            type: OSPF packet type.
            packet_length: Packet length (header included). If not given, it is
                computed as 16 plus the length of ``payload``.
            router_id: Router ID.
            area_id: Area ID.
            checksum: Checksum, two octets, kept as given, zeros too; computed
                where omitted, under ``PCAPKIT_CHECKSUM_COMPUTE``, over an IPv6
                ``pseudo``, or left to an IPv6 layer this packet is the payload
                of, and over an IPv4 one under
                :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``; zeros
                otherwise.
            instance_id: Instance ID.
            reserved: The reserved octet after the Instance ID.
            payload: Payload data.
            trailer: Octets after the packet, outside the Packet Length; written
                as is.
            pseudo: Pseudo-header of the enclosing IP layer; its length is
                replaced by the Packet Length.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not 3; if ``packet_length`` is not an
                :obj:`int` in ``0..65535``; if ``checksum`` is not two octets; if
                ``reserved`` is not one octet; or if ``type`` or ``instance_id``
                is anything but a member or an :obj:`int`, such as a name,
                :data:`None` or a :obj:`float`, is a :obj:`bool`, or is a member or
                code its 8 bits cannot carry.

        .. versionchanged:: 1.13.0

           Takes the Instance ID as a
           :class:`~pcapkit.const.ospf.v3_instance_id.V3InstanceID` member or a
           code (:issue:`4450`).

        """
        version = self._make_version(version)
        type_ = self._make_index(type, Enum_Packet, bits=8, name='type', alias='OSPF')
        schema = Schema_OSPFv3(
            version=version,
            type=type_,
            length=(16 + len(payload) if packet_length is None
                    else self._make_uint(packet_length, bits=16, name='packet length', alias='OSPF')),
            router_id=router_id,
            area_id=area_id,
            checksum=(b'\x00\x00' if checksum is None
                      else self._make_octets(checksum, size=2, name='checksum', alias='OSPF')),
            instance_id=self._make_index(instance_id, Enum_V3InstanceID, bits=8, name='instance ID',
                                         alias='OSPF'),
            reserved=self._make_octets(reserved, size=1, name='reserved octet', alias='OSPF'),
            payload=payload,
            trailer=trailer,
        )
        compute_declared(self, schema, checksum, Context(pseudo=pseudo))
        return schema

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        'chksum': 'checksum',
        'len': 'packet_length',
    }

    def __length_hint__(self) -> 'Literal[16]':
        """Return an estimated length for the object."""
        return 16

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_OSPFv3') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, ``version`` and ``reserved``.

        .. versionchanged:: 1.13.0

           Derived from :attr:`__rebuild_aliases__` but for ``version`` and
           ``reserved``, so a field absent from ``data`` is left out, for
           :meth:`make`'s default. A ``pseudo`` a hand-edited ``data`` adds takes
           effect where ``chksum`` is absent too, as the pseudo-header only feeds the
           checksum :meth:`make` computes. A key of ``data`` spelled as
           :meth:`make`'s keyword is read, so ``packet_length`` in place of ``len``
           writes that length, and ``checksum`` in place of ``chksum`` builds. A key
           of ``data`` beside the field an entry gives it for, such as ``checksum``
           beside ``chksum``, raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`4407`).

        """
        # NOTE: The version, and the reserved octet zero-filled where a capture cut it (#1458), read the cut
        # record, which no entry of the table can (#2880, #4407).
        return {**super()._make_data(data), 'version': cls._rebuilt_version(data, 3),
                'reserved': cls._fill_short_read(data.get('reserved', b'\x00'), size=1, model=data, field='reserved')}
