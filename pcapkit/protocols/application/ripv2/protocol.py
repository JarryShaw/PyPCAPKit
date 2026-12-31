# -*- coding: utf-8 -*-
"""RIPv2 - Routing Information Protocol version 2
====================================================

.. module:: pcapkit.protocols.application.ripv2.protocol

:mod:`pcapkit.protocols.application.ripv2.protocol` holds
:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`, the extractor for
the Routing Information Protocol version 2 (RIPv2) [:rfc:`2453`]. Its message
(:rfc:`2453#section-4`) opens with the header of RIPv1, and the headers of
:rfc:`1582` and :rfc:`2091` follow it as they do RIPv1's. Its entries are laid out
as below; one of a family other than IP (``2``) and Unspecified (``0``) is kept as
its Address Family Identifier and the 18 octets after it, as
:class:`~pcapkit.protocols.application.ripv2.data.OtherEntry`.

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``rip.entries[i].afi``           Address Family Identifier
   ------ ----- -------------------------------- ---------------------------------------
   2         16 ``rip.entries[i].route_tag``     Route Tag
   ------ ----- -------------------------------- ---------------------------------------
   4         32 ``rip.entries[i].address``       IPv4 address
   ------ ----- -------------------------------- ---------------------------------------
   8         64 ``rip.entries[i].mask``          Subnet Mask
   ------ ----- -------------------------------- ---------------------------------------
   12        96 ``rip.entries[i].next_hop``      Next Hop
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``rip.entries[i].metric``        Metric
   ====== ===== ================================ =======================================

A first entry of the family ``0xFFFF`` authenticates the message
(:rfc:`2453#section-4.1`), and is read as ``rip.auth``: a password, of type ``2``,
or cryptographic authentication, of type ``3`` (:rfc:`4822#section-2.1`), whose
RIPv2 Packet Length ends the entries and whose trailer, ``rip.auth_trailer``,
follows them. Another type's 16 octets are kept as captured.

.. versionadded:: 1.13.0

"""
from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from pcapkit.const.rip.address_family import AddressFamily as Enum_AddressFamily
from pcapkit.const.rip.authentication import Authentication as Enum_Authentication
from pcapkit.const.rip.command import Command as Enum_Command
from pcapkit.corekit.schema.short_read import cut_on_its_own, hoist_short_read
from pcapkit.protocols.application.rip.const import (RIP_AUTHENTICATION, RIP_COMMANDS,
                                                     RIP_ENTRY_COMMANDS, RIP_ENTRY_LENGTH,
                                                     RIP_EXTENSION_LENGTH, RIP_HEADER_LENGTH,
                                                     RIP_HEADER_ONLY_COMMANDS, RIP_INFINITY,
                                                     RIP_IP_FAMILIES, RIP_MAX_ENTRIES,
                                                     RIP_RESPONSE_COMMANDS, RIP_UPDATE_COMMANDS)
from pcapkit.protocols.application.rip.mimic import MIMIC_RULES
from pcapkit.protocols.application.rip.protocol import RIP
from pcapkit.protocols.application.ripv2.const import (RIPV2_AUTH_DATA_LENGTH,
                                                       RIPV2_AUTHENTICATION_LENGTH,
                                                       RIPV2_CRYPTOGRAPHIC, RIPV2_PASSWORD,
                                                       RIPV2_TRAILER, RIPV2_TRAILER_HEADER_LENGTH)
from pcapkit.protocols.application.ripv2.data import \
    AuthenticationTrailer as Data_AuthenticationTrailer
from pcapkit.protocols.application.ripv2.data import \
    CryptographicAuthentication as Data_CryptographicAuthentication
from pcapkit.protocols.application.ripv2.data import Entry as Data_Entry
from pcapkit.protocols.application.ripv2.data import OtherAuthentication as Data_OtherAuthentication
from pcapkit.protocols.application.ripv2.data import OtherEntry as Data_OtherEntry
from pcapkit.protocols.application.ripv2.data import \
    PasswordAuthentication as Data_PasswordAuthentication
from pcapkit.protocols.application.ripv2.data import RIPv2 as Data_RIPv2
from pcapkit.protocols.application.ripv2.schema import Authentication as Schema_Authentication
from pcapkit.protocols.application.ripv2.schema import \
    AuthenticationTrailer as Schema_AuthenticationTrailer
from pcapkit.protocols.application.ripv2.schema import Entry as Schema_Entry
from pcapkit.protocols.application.ripv2.schema import RIPv2 as Schema_RIPv2
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.contextvars import constructing, frame_depth
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Mapping, Optional

    from pcapkit.protocols.application.rip.data import Trigger as Data_Trigger
    from pcapkit.protocols.application.rip.data import Update as Data_Update
    from pcapkit.protocols.application.rip.data import UpdateRequest as Data_UpdateRequest
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema


__all__ = ['RIPv2']


class RIPv2(RIP[Data_RIPv2, Schema_RIPv2],
            schema=Schema_RIPv2, data=Data_RIPv2):
    """This class implements the Routing Information Protocol version 2 of :rfc:`2453`.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where its Version is not ``2``;
    * where, inside a frame, its octets on the wire end inside its headers, or,
      for a command carrying entries, inside an entry;
    * where an update header's Version is not ``1``, as :rfc:`2091` Section 5.1 has
      the message discarded;
    * under cryptographic authentication, where the RIPv2 Packet Length does not
      end a whole number of entries after the headers, any for a command carrying
      none, or, inside a frame, ends past the octets on the wire or fewer than 4
      octets before their end, short of the trailer's header
      (:rfc:`4822#section-2.1`).

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule:

    * a response's entry of the IP family whose metric is outside ``1..16``
      (:rfc:`2453#section-3.6`);
    * more than 25 entries, or 24 with an authentication entry
      (:rfc:`2453#section-4.1`);
    * an Update Response's entry of the IP family whose Next Hop is not zero
      (:rfc:`2091` Section 5);
    * an Update Request whose must-be-zero octets are not zero, or an update
      header whose Flush is neither ``0`` nor ``1`` (:rfc:`2091` Section 5.1);
    * cryptographic authentication whose reserved octets are not zero, whose Auth
      Data Len is not the octets of the trailer's Authentication Data, or whose
      trailer does not open with ``0xFFFF`` and ``0x0001`` (:rfc:`4822#section-2.1`);
    * octets past a Triggered Request, a Triggered Acknowledgement, an Update
      Request or an Update Acknowledge, which end with their headers
      (:rfc:`1582` Section 3, :rfc:`2091` Section 5), kept as the payload.

    The two octets after the Version are unused (:rfc:`2453#section-4`), and kept as
    captured. The body of a command none of :rfc:`2453`, :rfc:`1582` and
    :rfc:`2091` gives a format is kept as the payload. With
    :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or ``'scapy'``, the
    rules are read and built silently, and at ``'wireshark'`` an entry of a family
    Wireshark flags, or a message it marks malformed, warns; see its
    :ref:`Mimic Mode table <mimic-mode-ripv2>` and the family's
    :ref:`Mimic Mode table <mimic-mode-rip>`.

    """

    #: Octets of the message, its payload left out, as :meth:`read` reads them.
    _length: 'int'

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Routing Information Protocol version 2"]':
        """Name of current protocol."""
        return 'Routing Information Protocol version 2'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return self._length

    @property
    def command(self) -> 'Enum_Command':
        """Command."""
        return self._info.command

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["RIPv2"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name.

        """
        return ('RIPv2',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RIPv2':  # pylint: disable=unused-argument
        """Read Routing Information Protocol version 2.

        Structure of RIPv2 message [:rfc:`2453`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  command (1)  |  version (1)  |            unused             |
           +---------------+---------------+-------------------------------+
           | Address Family Identifier (2) |        Route Tag (2)          |
           +-------------------------------+-------------------------------+
           |                         IP Address (4)                        |
           +---------------------------------------------------------------+
           |                         Subnet Mask (4)                       |
           +---------------------------------------------------------------+
           |                         Next Hop (4)                          |
           +---------------------------------------------------------------+
           |                         Metric (4)                            |
           +---------------------------------------------------------------+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version is not 2; if, inside a frame, the octets
                on the wire end inside the headers or an entry; if an update
                header's Version is not 1; or if the RIPv2 Packet Length of
                cryptographic authentication does not fit the message.

        """
        schema = self.__header__
        if not cut_on_its_own(schema, 'version') and schema.version != 2:
            raise ProtocolError(f'RIPv2: invalid version: {schema.version}')

        command = schema.command
        auth = schema.auth if isinstance(schema.auth, Schema_Authentication) else None
        trailer = schema.auth_trailer if isinstance(schema.auth_trailer, Schema_AuthenticationTrailer) else None
        if trailer is not None:
            hoist_short_read(schema, 'auth_trailer', [trailer])
        extension = self._extension_length(schema)
        start = RIP_HEADER_LENGTH + extension + (0 if auth is None else RIP_ENTRY_LENGTH)
        crypto = auth is not None and auth.type == RIPV2_CRYPTOGRAPHIC and self._held(schema, 'auth') is None
        self._check_framing(start, command in RIP_ENTRY_COMMANDS and not crypto, length)
        headers = self._read_extension(schema)
        if crypto:
            self._check_crypto(auth, command, start, length)

        held = self._held(schema, 'entries')
        entries = [self._read_entry(item, index, command, held is None or held >= RIP_ENTRY_LENGTH * (index + 1))
                   for index, item in enumerate(schema.entries)]

        rip = Data_RIPv2(
            command=command,
            version=schema.version,
            reserved=schema.reserved,
            entries=tuple(entries),
        )
        if headers:
            rip.__update__(headers)
        if auth is not None:
            rip.__update__([
                ('auth', self._read_auth(auth, self._held(schema, 'auth') is None)),
            ])
        offset = start + RIP_ENTRY_LENGTH * len(entries)
        if trailer is not None:
            whole = self._held(schema, 'auth_trailer') is None
            rip.__update__([
                ('auth_trailer', self._read_trailer(trailer, auth, whole)),
            ])
            offset += RIPV2_TRAILER_HEADER_LENGTH + len(trailer.data)

        self._check_entries(command, len(entries), RIP_MAX_ENTRIES - (auth is not None))
        payload = len(self._get_payload())
        if payload and command in RIP_HEADER_ONLY_COMMANDS:
            report(f'RIPv2: {payload} octet(s) past a command {int(command)} message',
                   verdict=engine_verdict(MIMIC_RULES.payload))

        self._flag_engine(MIMIC_RULES.replay, length)

        self._length = offset
        return self._decode_next_layer(rip, -1, payload)

    def make(self, *,
             command: 'Enum_Command | int' = Enum_Command.Request,
             version: 'int' = 2,
             reserved: 'int' = 0,
             trigger: 'Optional[Data_Trigger | Mapping[str, Any]]' = None,
             update_request: 'Optional[Data_UpdateRequest | Mapping[str, Any]]' = None,
             update: 'Optional[Data_Update | Mapping[str, Any]]' = None,
             auth: 'Optional[Data_PasswordAuthentication | Data_CryptographicAuthentication | Data_OtherAuthentication | Mapping[str, Any]]' = None,
             entries: 'Iterable[Data_Entry | Data_OtherEntry | Mapping[str, Any]]' = (),
             auth_trailer: 'Optional[Data_AuthenticationTrailer | Mapping[str, Any]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_RIPv2':
        """Make (construct) packet data.

        Args:
            command: Command.
            version: Version, ``2``.
            reserved: The unused field after the Version.
            trigger: The header of a Triggered Request, Response or
                Acknowledgement, its data model or a mapping of its fields; zeros
                where not given, but for a Triggered Request, which then carries
                none.
            update_request: The header of an Update Request, likewise; Version
                ``1`` and zeros where not given.
            update: The header of an Update Response or Update Acknowledge,
                likewise; Version ``1`` and zeros where not given.
            auth: The authentication entry, its data model or a mapping of the
                model's fields: ``type``, ``2`` by default, and ``password``; or,
                for type ``3``, ``packet_length``, computed where not given,
                ``key_id``, ``auth_data_len``, 16 by default, ``sequence`` and
                ``reserved``; or ``value`` for another type.
            entries: Entries, each its data model or a mapping of the model's
                fields: the Address Family Identifier, ``afi``, and for the IP
                and the Unspecified families ``route_tag``, ``address``, ``mask``,
                ``next_hop`` and ``metric``, or ``value`` for another.
            auth_trailer: The trailer of cryptographic authentication, likewise:
                ``afi``, ``type`` and ``data``; ``0xFFFF``, ``1`` and the Auth
                Data Len in zeros where not given.
            payload: Octets past the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not 2; if a header, entries or
                authentication are given for a command that carries none, or a
                trailer without cryptographic authentication; if an entry is no
                mapping, or holds fields its family or type does not have; if a
                field does not fit; or if ``command`` (8 bits) or an Address Family
                Identifier or Authentication Type (16 bits) is a name, a
                :obj:`bool`, or a member or code its field cannot carry.

        """
        version = self._make_version(version)
        command_ = self._make_index(command, Enum_Command, bits=8, name='command')
        extension = self._make_extension(int(command_), trigger, update_request, update, optional=True)
        items = [self._make_entry(entry, index) for index, entry in enumerate(self._make_items(entries))]
        if items and int(command_) not in RIP_ENTRY_COMMANDS:
            raise ProtocolError(f'RIPv2: command {int(command_)} carries no entries')
        if auth is not None and int(command_) not in RIP_COMMANDS:
            raise ProtocolError(f'RIPv2: command {int(command_)} carries no authentication')
        headers = RIP_HEADER_LENGTH + (0 if all(value is None for value in extension.values())
                                       else RIP_EXTENSION_LENGTH)
        auth_ = None if auth is None else self._make_auth(auth, headers + RIP_ENTRY_LENGTH * (1 + len(items)))
        crypto = auth_ if auth_ is not None and auth_.type == RIPV2_CRYPTOGRAPHIC else None
        if auth_trailer is not None and crypto is None:
            raise ProtocolError('RIPv2: an authentication trailer needs cryptographic authentication')
        return Schema_RIPv2(
            command=command_,
            version=version,
            reserved=self._make_uint(reserved, bits=16, name='reserved'),
            trigger=extension['trigger'],
            update_request=extension['update_request'],
            update=extension['update'],
            auth=auth_,
            entries=items,
            auth_trailer=None if crypto is None else self._make_trailer(auth_trailer, crypto),
            payload=payload,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RIPv2') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``version``.

        """
        # NOTE: The version reads the cut record, which no entry of the table can (#2880, #4407).
        return {**super()._make_data(data), 'version': cls._rebuilt_version(data, 2)}

    def _check_crypto(self, auth: 'Schema_Authentication', command: 'int', start: 'int',
                      length: 'Optional[int]') -> 'None':
        """Refuse cryptographic authentication whose RIPv2 Packet Length does not fit the message.

        Args:
            auth: The authentication entry just parsed, of type 3.
            command: Its message's command.
            start: Octets of the message's headers, the entries' offset.
            length: Length of packet data.

        Raises:
            ProtocolError: If the Packet Length does not end a whole number of
                entries after ``start``, any for a command carrying none; or if,
                inside a frame, it ends past the octets on the wire, or fewer than
                the trailer's 4 before their end (:rfc:`4822#section-2.1`).

        """
        size = auth.packet_length - start
        if size < 0 or size % RIP_ENTRY_LENGTH or (size and command not in RIP_ENTRY_COMMANDS):
            raise ProtocolError(f'RIPv2: invalid packet length: {auth.packet_length}, not {start} octet(s) '
                                f'of headers and whole {RIP_ENTRY_LENGTH}-octet entries')
        if not frame_depth.get() or constructing.get() or length is None:
            return
        if auth.packet_length > length:
            raise ProtocolError(f'RIPv2: packet length {auth.packet_length} past the {length} octet(s) on the wire')
        if length - auth.packet_length < RIPV2_TRAILER_HEADER_LENGTH:
            raise ProtocolError(f'RIPv2: {length - auth.packet_length} octet(s) of authentication trailer '
                                f'on the wire, short of its {RIPV2_TRAILER_HEADER_LENGTH}-octet header')

    def _read_entry(self, entry: 'Schema_Entry', index: 'int', command: 'int',
                    whole: 'bool') -> 'Data_Entry | Data_OtherEntry':
        """Read an entry, and check it where the data holds all of it.

        Args:
            entry: The entry just parsed.
            index: Its index.
            command: Its message's command.
            whole: Whether the data holds all of it.

        Returns:
            Its data model.

        Warns:
            ProtocolWarning: Where, in a response, an IP entry's metric is outside
                ``1..16`` (:rfc:`2453#section-3.6`), or, in an Update Response, its
                Next Hop is not zero (:rfc:`2091` Section 5).

        """
        if entry.afi not in RIP_IP_FAMILIES:
            return Data_OtherEntry(afi=entry.afi, value=entry.value)
        if whole and entry.afi == 2:
            if command in RIP_RESPONSE_COMMANDS and not 1 <= entry.metric <= RIP_INFINITY:
                report(f'RIPv2: entry {index}: invalid metric: {entry.metric}',
                       verdict=engine_verdict(MIMIC_RULES.metric))
            if command in RIP_UPDATE_COMMANDS and int(entry.next_hop):
                report(f'RIPv2: entry {index}: Update Response next hop: {entry.next_hop}',
                       verdict=engine_verdict(MIMIC_RULES.next_hop))
        return Data_Entry(
            afi=entry.afi,
            route_tag=entry.route_tag,
            address=entry.address,
            mask=entry.mask,
            next_hop=entry.next_hop,
            metric=entry.metric,
        )

    def _make_entry(self, entry: 'Any', index: 'int') -> 'Schema_Entry':
        """Make an entry.

        Args:
            entry: Its data model, or a mapping of the model's fields.
            index: Its index, for the error message.

        Returns:
            Its schema.

        Raises:
            ProtocolError: If ``entry`` is no mapping, holds fields its family does
                not have, or a field does not fit.

        """
        name = f'entry {index}'
        if not hasattr(entry, 'get'):
            raise ProtocolError(f'RIPv2: invalid {name}: {entry!r}')
        afi = self._make_index(entry.get('afi', 2), Enum_AddressFamily, bits=16, name=f'{name} address family')
        if int(afi) not in RIP_IP_FAMILIES:
            given = self._make_mapping(entry, name, {'afi': afi, 'value': bytes(RIP_ENTRY_LENGTH - 2)})
            return Schema_Entry(afi=afi, value=self._make_octets(given['value'], size=RIP_ENTRY_LENGTH - 2,
                                                                 name=f'{name} value'))
        given = self._make_mapping(entry, name, {'afi': afi, 'route_tag': 0, 'address': '0.0.0.0',  # nosec: B104
                                                 'mask': '0.0.0.0', 'next_hop': '0.0.0.0',  # nosec: B104
                                                 'metric': RIP_INFINITY})
        return Schema_Entry(
            afi=afi,
            route_tag=self._make_uint(given['route_tag'], bits=16, name=f'{name} route tag'),
            address=self._make_address(given['address'], IPv4Address, f'{name} address'),
            mask=self._make_address(given['mask'], IPv4Address, f'{name} mask'),
            next_hop=self._make_address(given['next_hop'], IPv4Address, f'{name} next hop'),
            metric=self._make_uint(given['metric'], bits=32, name=f'{name} metric'),
        )

    def _read_auth(self, auth: 'Schema_Authentication', whole: 'bool'
                   ) -> 'Data_PasswordAuthentication | Data_CryptographicAuthentication | Data_OtherAuthentication':
        """Read the authentication entry, and check it where the data holds all of it.

        Args:
            auth: The entry just parsed.
            whole: Whether the data holds all of it.

        Returns:
            Its data model, by its Authentication Type.

        Warns:
            ProtocolWarning: Where cryptographic authentication's reserved octets
                are not zero (:rfc:`4822#section-2.1`).

        """
        if auth.type == RIPV2_PASSWORD:
            return Data_PasswordAuthentication(type=auth.type, password=auth.password)
        if auth.type != RIPV2_CRYPTOGRAPHIC:
            return Data_OtherAuthentication(type=auth.type, value=auth.value)
        if whole and any(auth.reserved):
            report(f'RIPv2: cryptographic authentication: must-be-zero octets: {auth.reserved.hex()}',
                   verdict=engine_verdict(MIMIC_RULES.auth_reserved))
        return Data_CryptographicAuthentication(
            type=auth.type,
            packet_length=auth.packet_length,
            key_id=auth.key_id,
            auth_data_len=auth.auth_data_len,
            sequence=auth.sequence,
            reserved=auth.reserved,
        )

    def _make_auth(self, auth: 'Any', packet_length: 'int') -> 'Schema_Authentication':
        """Make the authentication entry.

        Args:
            auth: Its data model, or a mapping of the model's fields.
            packet_length: The RIPv2 Packet Length of the message made, for
                cryptographic authentication given none.

        Returns:
            Its schema.

        Raises:
            ProtocolError: If ``auth`` is no mapping, holds fields its type does not
                have, or a field does not fit.

        """
        if not hasattr(auth, 'get'):
            raise ProtocolError(f'RIPv2: invalid auth: {auth!r}')
        type_ = self._make_index(auth.get('type', RIPV2_PASSWORD), Enum_Authentication, bits=16,
                                 name='authentication type')
        if type_ == RIPV2_PASSWORD:
            given = self._make_mapping(auth, 'auth', {'type': type_, 'password': bytes(RIPV2_AUTHENTICATION_LENGTH)})
            return Schema_Authentication(afi=RIP_AUTHENTICATION, type=type_, password=self._make_octets(
                given['password'], size=RIPV2_AUTHENTICATION_LENGTH, name='password'))
        if type_ != RIPV2_CRYPTOGRAPHIC:
            given = self._make_mapping(auth, 'auth', {'type': type_, 'value': bytes(RIPV2_AUTHENTICATION_LENGTH)})
            return Schema_Authentication(afi=RIP_AUTHENTICATION, type=type_, value=self._make_octets(
                given['value'], size=RIPV2_AUTHENTICATION_LENGTH, name='authentication value'))
        given = self._make_mapping(auth, 'auth', {'type': type_, 'packet_length': None, 'key_id': 0,
                                                  'auth_data_len': RIPV2_AUTH_DATA_LENGTH, 'sequence': 0,
                                                  'reserved': bytes(8)})
        return Schema_Authentication(
            afi=RIP_AUTHENTICATION,
            type=type_,
            packet_length=self._make_uint(packet_length if given['packet_length'] is None
                                          else given['packet_length'], bits=16, name='packet length'),
            key_id=self._make_uint(given['key_id'], bits=8, name='key ID'),
            auth_data_len=self._make_uint(given['auth_data_len'], bits=8, name='auth data len'),
            sequence=self._make_uint(given['sequence'], bits=32, name='sequence number'),
            reserved=self._make_octets(given['reserved'], size=8, name='authentication reserved'),
        )

    def _read_trailer(self, trailer: 'Schema_AuthenticationTrailer', auth: 'Schema_Authentication',
                      whole: 'bool') -> 'Data_AuthenticationTrailer':
        """Read the authentication trailer, and check it where the data holds all of it.

        Args:
            trailer: The trailer just parsed.
            auth: The authentication entry, of type 3.
            whole: Whether the data holds all of the trailer.

        Returns:
            Its data model.

        Warns:
            ProtocolWarning: Where it does not open with ``0xFFFF`` and ``0x0001``,
                or its Authentication Data is not the Auth Data Len octets
                (:rfc:`4822#section-2.1`); on its own, fewer may be a cut.

        """
        if whole:
            if trailer.afi != RIP_AUTHENTICATION or trailer.type != RIPV2_TRAILER:
                report(f'RIPv2: authentication trailer: invalid header: {int(trailer.afi):#06x} '
                       f'{int(trailer.type):#06x}', verdict=engine_verdict(MIMIC_RULES.trailer))
            # NOTE: On its own the end of the data is a cut (#2880), so Authentication Data short of
            # the Auth Data Len may be one; inside a frame, the octets on the wire end the trailer.
            size = len(trailer.data)
            if auth.auth_data_len != size and (size > auth.auth_data_len or frame_depth.get()
                                                or constructing.get() == 'fields'):
                report(f'RIPv2: auth data len {auth.auth_data_len}, not the {size} '
                       f'octet(s) of the trailer', verdict=engine_verdict(MIMIC_RULES.auth_data_len))
        return Data_AuthenticationTrailer(afi=trailer.afi, type=trailer.type, data=trailer.data)

    def _make_trailer(self, trailer: 'Any', auth: 'Schema_Authentication') -> 'Schema_AuthenticationTrailer':
        """Make the authentication trailer.

        Args:
            trailer: Its data model, a mapping of the model's fields, or
                :obj:`None` for the defaults.
            auth: The authentication entry made, of type 3.

        Returns:
            Its schema.

        Raises:
            ProtocolError: If ``trailer`` is no mapping, or a field does not fit.

        """
        given = self._make_mapping(trailer, 'auth_trailer', {'afi': RIP_AUTHENTICATION, 'type': RIPV2_TRAILER,
                                                             'data': bytes(auth.auth_data_len)})
        data = given['data']
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'RIPv2: invalid authentication data: {data!r}')
        return Schema_AuthenticationTrailer(
            afi=self._make_index(given['afi'], Enum_AddressFamily, bits=16, name='trailer address family'),
            type=self._make_index(given['type'], Enum_Authentication, bits=16, name='trailer type'),
            data=bytes(data),
        )
