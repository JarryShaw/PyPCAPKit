# -*- coding: utf-8 -*-
"""OSPFv2 - Open Shortest Path First version 2
=================================================

.. module:: pcapkit.protocols.application.ospfv2.protocol

:mod:`pcapkit.protocols.application.ospfv2.protocol` holds
:class:`~pcapkit.protocols.application.ospfv2.protocol.OSPFv2`, the extractor for
Open Shortest Path First version 2 (OSPFv2) [:rfc:`2328`], whose header
(:rfc:`2328#appendix-A.3.1`), with the Instance ID of :rfc:`6549#section-2`, is:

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
   15       120 ``ospf.autype``      Authentication Type
   ------ ----- -------------------- -------------------------------
   16       128 ``ospf.auth``        Authentication
   ====== ===== ==================== ===============================

.. versionadded:: 1.8.1

   Takes over the parsing that :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`
   carried, with its header schema and data model (:issue:`3105`).

"""
import collections.abc
import ipaddress
from typing import TYPE_CHECKING, cast

from pcapkit.const.ospf.authentication import Authentication as Enum_Authentication
from pcapkit.const.ospf.instance_id import InstanceID as Enum_InstanceID
from pcapkit.const.ospf.packet import Packet as Enum_Packet
from pcapkit.corekit.checksum.spec import compute_declared, verify_declared
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.corekit.schema.value_rules import check_rules
from pcapkit.protocols.application.ospf.protocol import OSPF
from pcapkit.protocols.application.ospfv2.data import \
    CryptographicAuthentication as Data_CryptographicAuthentication
from pcapkit.protocols.application.ospfv2.data import \
    ExtendedCryptographicAuthentication as Data_ExtendedCryptographicAuthentication
from pcapkit.protocols.application.ospfv2.data import OSPFv2 as Data_OSPFv2
from pcapkit.protocols.application.ospfv2.mimic import MIMIC_RULES
from pcapkit.protocols.application.ospfv2.schema import \
    CryptographicAuthentication as Schema_CryptographicAuthentication
from pcapkit.protocols.application.ospfv2.schema import \
    ExtendedCryptographicAuthentication as Schema_ExtendedCryptographicAuthentication
from pcapkit.protocols.application.ospfv2.schema import OSPFv2 as Schema_OSPFv2
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.utilities.conformance import Verdict, engine_verdict, report
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Literal, Optional

    from pcapkit.protocols.schema import Schema

__all__ = ['OSPFv2']


class OSPFv2(OSPF[Data_OSPFv2, Schema_OSPFv2],
             schema=Schema_OSPFv2, data=Data_OSPFv2):
    """This class implements Open Shortest Path First version 2.

    .. versionadded:: 1.8.1

       Takes over the parsing that :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`
       carried (:issue:`3105`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'Literal[24]':
        """Header length of current protocol."""
        return 24

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["OSPFv2"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member.

        """
        return ('OSPFv2',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_OSPFv2':
        """Read Open Shortest Path First version 2.

        Structure of OSPFv2 header [:rfc:`2328`][:rfc:`6549`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Version #   |     Type      |         Packet length         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Router ID                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Area ID                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Checksum            |  Instance ID  |    AuType     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Authentication                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Authentication                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        :rfc:`6549#section-2` splits the 16-bit AuType of :rfc:`2328#appendix-A.3.1`
        into the Instance ID and an 8-bit AuType, but :ref:`mimic-mode-ospfv2` reads
        the 16-bit one where its engine does.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version is not 2 (:rfc:`2328#section-8.2`).

        .. versionchanged:: 1.13.0

           Reads the Authentication of AuType 3 (:rfc:`7474#section-3`) and places its
           digest, leaving its checksum unverified, as AuType 2's (:issue:`4357`), and
           warns of reserved octets of AuType 2 or 3 that are not zero (:issue:`4421`).
           Reads the Instance ID and an 8-bit AuType (:rfc:`6549#section-2`,
           :issue:`4430`). Warns of octets past the Packet Length, its digest and LLS
           data block, as :class:`~pcapkit.utilities.warnings.TrailerWarning`
           (:issue:`4323`).

        """
        schema = self.__header__
        if not cut_on_its_own(schema, 'version') and schema.version != 2:
            raise ProtocolError(f'OSPFv2: invalid version: {schema.version}')

        # Set before _decode_next_layer below, which reads self.alias.
        self._version = schema.version

        ospf = Data_OSPFv2(
            version=schema.version,
            type=schema.type,
            len=schema.length,
            router_id=schema.router_id,
            area_id=schema.area_id,
            chksum=schema.checksum,
            autype=schema.auth_type,
        )
        if engine_verdict(MIMIC_RULES.instance_id) != Verdict.AUTYPE:
            ospf.__update__([
                ('instance_id', schema.instance_id),
            ])
        length = schema.length if schema.length else (length or len(self))

        if isinstance(schema.auth_data, Schema_CryptographicAuthentication):
            ospf.__update__([
                ('auth', self._read_encrypt_auth(schema.auth_data)),
            ])
        elif isinstance(schema.auth_data, Schema_ExtendedCryptographicAuthentication):
            ospf.__update__([
                ('auth', self._read_extended_auth(schema.auth_data, schema.trailer)),
            ])
        else:
            ospf.__update__([
                ('auth', schema.auth_data),
            ])
        if not isinstance(schema.auth_data, bytes):
            check_rules(schema.auth_data, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved))

        # NOTE: Octets past the Packet Length (a cryptographic digest among them) belong to
        # this layer, as its length leaves them out, and are rebuilt as captured (#1455).
        keep_trailer(schema, ospf, alias=self.alias, length='Packet Length', padded_to=kwargs.get('padded_to'))

        # NOTE: A cut before the Version octet leaves nothing to verify.
        if ospf.version == 2:
            verify_declared(self, ospf)

        # OSPF carries no next-protocol field -- the body is LSAs and packet-type
        # specific fields, which pcapkit does not dissect -- so dispatch on the
        # -1 sentinel, as ARP does, rather than on a code read off the wire;
        # ``Application._decode_next_layer`` refuses any other value.
        return self._decode_next_layer(ospf, -1, length - self.length)

    def make(self, *,
             version: 'int' = 2,
             type: 'Enum_Packet | int' = Enum_Packet.Hello,
             packet_length: 'Optional[int]' = None,
             router_id: 'IPv4Address | str | bytes | bytearray' = '0.0.0.0',  # nosec: B104
             area_id: 'IPv4Address | str | bytes | bytearray' = '0.0.0.0',  # nosec: B104
             checksum: 'Optional[bytes]' = None,
             instance_id: 'Enum_InstanceID | int' = Enum_InstanceID.Base_IPv4_Unicast_Instance,
             auth_type: 'Enum_Authentication | int' = Enum_Authentication.No_Authentication,
             auth_data: 'bytes | Schema_CryptographicAuthentication | Data_CryptographicAuthentication | '
                        'Schema_ExtendedCryptographicAuthentication | Data_ExtendedCryptographicAuthentication | '
                        'dict[str, Any]' = b'\x00\x00\x00\x00\x00\x00\x00\x00',
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_OSPFv2':
        """Make (construct) packet data.

        Args:
            version: OSPF version number, ``2``.
            type: OSPF packet type.
            packet_length: Packet length (header included). If not given, it is
                computed as 24 plus the length of ``payload``. Give it
                explicitly when ``payload`` carries octets outside the OSPF
                packet, or pass those as ``trailer`` instead.
            router_id: Router ID.
            area_id: Area ID.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, computed
                for version 2 over the packet but its authentication field
                (:rfc:`2328#appendix-A.3.1`); zero otherwise, as cryptographic
                authentication, AuType 2 or 3, leaves it (:rfc:`2328#appendix-D.4.3`),
                but where :ref:`mimic-mode-ospfv2` computes it.
            instance_id: Instance ID (:rfc:`6549#section-2`), which must be 0 where
                :ref:`mimic-mode-ospfv2` reads a 16-bit AuType.
            auth_type: Authentication type, 8 bits after the Instance ID, but 16 bits
                where :ref:`mimic-mode-ospfv2` reads no Instance ID.
            auth_data: Authentication data: 8 octets, or, under cryptographic
                authentication, AuType 2 or 3, also a schema, a data model, or the
                :obj:`dict` form of a data model, but 8 octets alone where
                :ref:`mimic-mode-ospfv2` reads either as octets.
            payload: Payload data.
            trailer: Octets after the packet, outside the Packet Length, such
                as the message digest appended under cryptographic
                authentication (:rfc:`2328#appendix-D.4.3`), after AuType 3's
                sequence number (:rfc:`7474#section-2`); written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not 2; if ``auth_data`` is of an invalid
                type, is :obj:`bytes` that are not exactly 8 octets long, is a
                :obj:`dict` missing a required key, carries ``reserved`` octets
                that are not two (three under AuType 3) or are not zero, carries
                an AuType 3 ``len`` under 8, or carries a ``seq`` that is not the
                first 8 octets of ``trailer``; if
                ``packet_length`` is not an :obj:`int` in ``0..65535``; if
                ``checksum`` is not two octets; if ``instance_id`` is not 0 where
                :ref:`mimic-mode-ospfv2` reads a 16-bit AuType; or if ``type``,
                ``instance_id`` or ``auth_type`` is a name, a :obj:`bool`, or a
                member or code its field cannot carry.

        .. versionchanged:: 1.13.0

           Builds the Authentication of AuType 3 from a schema, a data model or a
           :obj:`dict` (:rfc:`7474#section-3`, :issue:`4357`), leaving its checksum
           uncalculated, as AuType 2's; refuses reserved octets of AuType 2 or 3 that
           are not zero (:issue:`4421`), and builds AuType 2 from 8 octets alone where
           :ref:`mimic-mode-ospfv2` reads it as octets (:issue:`4422`). Takes the
           Instance ID, and ``auth_type`` in 8 bits, refusing a code of 256 or more,
           but where :ref:`mimic-mode-ospfv2` reads a 16-bit AuType
           (:rfc:`6549#section-2`, :issue:`4430`); the Instance ID as an
           :class:`~pcapkit.const.ospf.instance_id.InstanceID` member or a code
           (:issue:`4440`).

        """
        version = self._make_version(version)
        type_ = self._make_index(type, Enum_Packet, bits=8, name='type', alias='OSPF')
        instance_id_ = self._make_index(instance_id, Enum_InstanceID, bits=8, name='instance ID', alias='OSPF')
        if engine_verdict(MIMIC_RULES.instance_id) == Verdict.AUTYPE:
            if instance_id_:
                raise ProtocolError(f'OSPF: instance ID {instance_id_} needs the 8-bit AuType of RFC 6549, '
                                    'where Mimic Mode reads a 16-bit one')
            auth_type_ = self._make_index(auth_type, Enum_Authentication, bits=16,
                                          name='authentication type', alias='OSPF')
        else:
            auth_type_ = self._make_index(auth_type, Enum_Authentication, bits=8,
                                          name='authentication type', alias='OSPF')

        data: 'bytes | Schema_CryptographicAuthentication | Schema_ExtendedCryptographicAuthentication'
        if auth_type_ == Enum_Authentication.Cryptographic_authentication \
                and engine_verdict(MIMIC_RULES.authentication) != Verdict.OCTETS:
            data = self._make_encrypt_auth(cast('Any', auth_data))
        elif auth_type_ == Enum_Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers \
                and engine_verdict(MIMIC_RULES.extended_authentication) != Verdict.OCTETS:
            data = self._make_extended_auth(cast('Any', auth_data), trailer)
        else:
            if not isinstance(auth_data, bytes):
                raise ProtocolError(f'OSPF: invalid type for authentication data: {auth_data!r}')
            if len(auth_data) != 8:
                raise ProtocolError(f'OSPF: authentication data must be 8 octets: {auth_data!r}')
            data = auth_data

        if packet_length is None:
            packet_length = 24 + len(payload)
        else:
            packet_length = self._make_uint(packet_length, bits=16, name='packet length', alias='OSPF')

        schema = Schema_OSPFv2(
            version=version,
            type=type_,
            length=packet_length,
            router_id=router_id,
            area_id=area_id,
            checksum=(b'\x00\x00' if checksum is None
                      else self._make_octets(checksum, size=2, name='checksum', alias='OSPF')),
            instance_id=instance_id_,
            auth_type=auth_type_,
            auth_data=data,
            payload=payload,
            trailer=trailer,
        )

        compute_declared(self, schema, checksum)
        return schema

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        'auth': 'auth_data',
        'autype': 'auth_type',
        'chksum': 'checksum',
        'len': 'packet_length',
    }

    def __length_hint__(self) -> 'Literal[24]':
        """Return an estimated length for the object."""
        return 24

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_OSPFv2') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, with the reserved octets of
            ``auth_data`` zero-filled where a capture cut them, and ``version``.

        .. versionchanged:: 1.13.0

           Derived from :attr:`__rebuild_aliases__` but for ``version`` and the
           reserved octets of ``auth_data``, so a field absent from ``data``, ``auth``
           too, is left out, for :meth:`make`'s default. A key of ``data`` spelled as
           :meth:`make`'s keyword is read, so ``packet_length`` in place of ``len``
           writes that length, and ``checksum`` or ``auth_data`` in place of
           ``chksum`` or ``auth`` builds. A key of ``data`` beside the field an entry
           gives it for, such as ``checksum`` beside ``chksum``, raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`4407`).

        """
        # NOTE: The version and the reserved octets of ``auth`` read the cut record, which no entry of the
        # table can (#2880, #4407).
        rebuilt = {**super()._make_data(data), 'version': cls._rebuilt_version(data, 2)}
        auth = rebuilt.get('auth_data')  # type: Any
        # NOTE: Reserved octets a capture cut inside are zero-filled (#1458), in
        # the data model or the dict form ``to_dict()`` gives of it; AuType 3 has three (#4357).
        if isinstance(auth, collections.abc.Mapping):
            extended = (rebuilt.get('auth_type')
                        == Enum_Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers)
            size = 3 if extended else 2
            reserved = auth.get('reserved', b'\x00' * size)
            filled = cls._fill_short_read(reserved, size=size, model=data, field='auth_data')
            if filled is not reserved:
                rebuilt['auth_data'] = {**auth, 'reserved': filled}
        return rebuilt

    def _read_encrypt_auth(self, schema: 'Schema_CryptographicAuthentication') -> 'Data_CryptographicAuthentication':
        """Read Authentication field when Cryptographic Authentication is employed,
        i.e. :attr:`~pcapkit.protocols.application.ospfv2.data.OSPFv2.autype` is ``2``.

        Structure of Cryptographic Authentication [:rfc:`2328`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |              0                |    Key ID     | Auth Data Len |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 Cryptographic sequence number                 |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed authentication data

        Returns:
            Parsed packet data.

        """
        auth = Data_CryptographicAuthentication(
            reserved=schema.reserved,
            key_id=schema.key_id,
            len=schema.len,
            seq=schema.seq,
        )
        return auth

    def _make_encrypt_auth(self,
                           auth_data: 'bytes | Schema_CryptographicAuthentication | Data_CryptographicAuthentication | dict[str, Any]'  # pylint: disable=line-too-long
                           ) -> 'Schema_CryptographicAuthentication':
        """Make Authentication field when Cryptographic Authentication is employed.

        Args:
            auth_data: Authentication data, as raw octets, a schema, a data
                model, or the :obj:`dict` form of a data model.

        Returns:
            Authentication schema.

        Raises:
            ProtocolError: If ``auth_data`` is of an invalid type, is
                :obj:`bytes` that are not exactly 8 octets long, is a
                :obj:`dict` missing a required key, or carries ``reserved``
                octets that are not two.

        """
        if isinstance(auth_data, Schema_CryptographicAuthentication):
            return auth_data
        if isinstance(auth_data, bytes):
            if len(auth_data) != 8:
                raise ProtocolError(f'OSPF: authentication data must be 8 octets: {auth_data!r}')
            return Schema_CryptographicAuthentication.unpack(auth_data)  # type: ignore[call-arg,misc]
        if isinstance(auth_data, Data_CryptographicAuthentication):
            return Schema_CryptographicAuthentication(
                reserved=self._make_octets(getattr(auth_data, 'reserved', b'\x00\x00'), size=2,
                                           name='reserved octets', alias='OSPF'),
                key_id=auth_data.key_id,
                len=auth_data.len,
                seq=auth_data.seq,
            )
        # NOTE: The ``to_dict()`` form of the info above, which ``from_data``
        # passes through as is (#1464).
        if isinstance(auth_data, dict):
            try:
                return Schema_CryptographicAuthentication(
                    reserved=self._make_octets(auth_data.get('reserved', b'\x00\x00'), size=2,
                                               name='reserved octets', alias='OSPF'),
                    key_id=auth_data['key_id'],
                    len=auth_data['len'],
                    seq=auth_data['seq'],
                )
            except KeyError as exc:
                raise ProtocolError(f'OSPF: missing {exc} in auth_data: {auth_data!r}') from None
        raise ProtocolError(f'OSPF: invalid type for auth_data: {auth_data!r}')

    def _read_extended_auth(self, schema: 'Schema_ExtendedCryptographicAuthentication',
                            trailer: 'bytes') -> 'Data_ExtendedCryptographicAuthentication':
        """Read Authentication field when Cryptographic Authentication with Extended
        Sequence Numbers is employed, i.e.
        :attr:`~pcapkit.protocols.application.ospfv2.data.OSPFv2.autype` is ``3``.

        Structure of Cryptographic Authentication with Extended Sequence Numbers
        [:rfc:`7474`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                               0               | Auth Data Len |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Key ID                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The 64-bit sequence number is the first 8 octets after the packet, which
        Auth Data Len counts with the digest after them (:rfc:`7474#section-2`).

        Args:
            schema: parsed authentication data
            trailer: octets captured past the Packet Length

        Returns:
            Parsed packet data, with its ``seq`` where Auth Data Len and
            ``trailer`` hold its 8 octets.

        Warns:
            ProtocolWarning: If Auth Data Len is under the 8 octets of the sequence
                number, through :func:`~pcapkit.utilities.conformance.report`, which
                refuses it on a fresh construction (:issue:`4421`).

        .. versionadded:: 1.13.0

        """
        if not cut_on_its_own(schema, 'len') and schema.len < 8:
            report(f'{self.alias}: invalid authentication data length: {schema.len}, '
                   'under the 8 octets of its sequence number')
        auth = Data_ExtendedCryptographicAuthentication(
            reserved=schema.reserved,
            len=schema.len,
            key_id=schema.key_id,
        )
        if schema.len >= 8 and len(trailer) >= 8:
            auth.__update__([
                ('seq', int.from_bytes(trailer[:8], 'big')),
            ])
        return auth

    def _make_extended_auth(self, auth_data: 'bytes | Schema_ExtendedCryptographicAuthentication | '
                                             'Data_ExtendedCryptographicAuthentication | dict[str, Any]',
                            trailer: 'bytes') -> 'Schema_ExtendedCryptographicAuthentication':
        """Make Authentication field when Cryptographic Authentication with Extended
        Sequence Numbers is employed.

        Args:
            auth_data: Authentication data, as raw octets, a schema, a data
                model, or the :obj:`dict` form of a data model.
            trailer: Octets after the packet, which open with the sequence
                number (:rfc:`7474#section-2`).

        Returns:
            Authentication schema.

        Raises:
            ProtocolError: If ``auth_data`` is of an invalid type, is
                :obj:`bytes` that are not exactly 8 octets long, is a
                :obj:`dict` missing a required key, carries ``reserved``
                octets that are not three, or carries a ``seq`` that is not
                the first 8 octets of ``trailer``.

        .. versionadded:: 1.13.0

        """
        if isinstance(auth_data, Schema_ExtendedCryptographicAuthentication):
            return auth_data
        if isinstance(auth_data, bytes):
            if len(auth_data) != 8:
                raise ProtocolError(f'OSPF: authentication data must be 8 octets: {auth_data!r}')
            return Schema_ExtendedCryptographicAuthentication.unpack(auth_data)  # type: ignore[call-arg,misc]
        # NOTE: A data model, or the ``to_dict()`` form of one, which ``from_data``
        # passes through as is (#1464).
        if not isinstance(auth_data, (Data_ExtendedCryptographicAuthentication, dict)):
            raise ProtocolError(f'OSPF: invalid type for auth_data: {auth_data!r}')
        # NOTE: The sequence number is read from the trailer, which builds it (#4357).
        seq = auth_data.get('seq')
        if seq is not None:
            seq = self._make_uint(seq, bits=64, name='sequence number', alias='OSPF')
            if trailer[:8] != seq.to_bytes(8, 'big'):
                raise ProtocolError(f'OSPF: sequence number {seq} is not the first 8 octets '
                                    f'of the trailer: {trailer[:8]!r}')
        try:
            return Schema_ExtendedCryptographicAuthentication(
                reserved=self._make_octets(auth_data.get('reserved', b'\x00\x00\x00'), size=3,
                                           name='reserved octets', alias='OSPF'),
                len=auth_data['len'],
                key_id=auth_data['key_id'],
            )
        except KeyError as exc:
            raise ProtocolError(f'OSPF: missing {exc} in auth_data: {auth_data!r}') from None

    def _read_id_numbers(self, id: 'bytes') -> 'IPv4Address':
        """Read router and area IDs.

        Args:
            id: ID bytes.

        Returns:
            Parsed IDs as an IPv4 address.

        """
        #_byte = self._read_fileng(4)
        #_addr = '.'.join(str(_) for _ in _byte)
        return ipaddress.ip_address(id)  # type: ignore[return-value]

    def _make_id_numbers(self, id: 'IPv4Address | str | bytes | bytearray') -> 'bytes':
        """Make router and area IDs.

        Args:
            id: ID.

        Returns:
            ID bytes.

        Raises:
            FieldValueError: If ``id`` is a :obj:`bool` (see
                :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`).

        Notes:
            Latent rather than live: nothing in this module calls this method
            (:meth:`make` builds ``router_id``/``area_id`` straight from its
            own arguments), so the only caller is a unit test. It is routed
            through :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`
            anyway, so that a future caller passing a :obj:`bool` gets
            :exc:`~pcapkit.utilities.exceptions.FieldValueError` rather than a
            silent ``0.0.0.1``.

        """
        return cast('IPv4Address', parse_ip_address(
            id, f'{self.__class__.__name__}: invalid ID', version=4)).packed
