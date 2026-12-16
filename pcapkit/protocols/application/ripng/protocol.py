# -*- coding: utf-8 -*-
"""RIPng - RIPng for IPv6
============================

.. module:: pcapkit.protocols.application.ripng.protocol

:mod:`pcapkit.protocols.application.ripng.protocol` holds
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`, the extractor for
RIPng for IPv6 [:rfc:`2080`], at UDP port 521. Its message opens with the header of
RIP, and its route table entries (:rfc:`2080#section-2.1`) are laid out as below:

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``ripng.entries[i].prefix``      IPv6 prefix
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``ripng.entries[i].route_tag``   Route Tag
   ------ ----- -------------------------------- ---------------------------------------
   18       144 ``ripng.entries[i].prefix_len``  Prefix Length
   ------ ----- -------------------------------- ---------------------------------------
   19       152 ``ripng.entries[i].metric``      Metric
   ====== ===== ================================ =======================================

An entry whose metric is ``0xFF`` gives the next hop of the entries after it, its
prefix the next hop's address (:rfc:`2080#section-2.1.1`).

.. versionadded:: 1.13.0

"""
from ipaddress import IPv6Address
from typing import TYPE_CHECKING

from pcapkit.const.rip.ripng_command import RIPngCommand as Enum_RIPngCommand
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.application.rip.const import (RIP_ENTRY_LENGTH, RIP_HEADER_LENGTH,
                                                     RIP_INFINITY)
from pcapkit.protocols.application.rip.protocol import RIP
from pcapkit.protocols.application.ripng.const import (RIPNG_COMMANDS, RIPNG_MIMIC, RIPNG_NEXT_HOP,
                                                       RIPNG_PREFIX_LENGTH, RIPNG_RESPONSE,
                                                       RIPNG_VERSION)
from pcapkit.protocols.application.ripng.data import RTE as Data_RTE
from pcapkit.protocols.application.ripng.data import RIPng as Data_RIPng
from pcapkit.protocols.application.ripng.schema import RTE as Schema_RTE
from pcapkit.protocols.application.ripng.schema import RIPng as Schema_RIPng
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['RIPng']

#: The UDP port registry :meth:`RIPng.index_member` reads its member from, named
#: lazily, as :mod:`pcapkit.protocols.application.rip.protocol` names it.
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')


class RIPng(RIP[Data_RIPng, Schema_RIPng],
            schema=Schema_RIPng, data=Data_RIPng):
    """This class implements RIPng for IPv6 of :rfc:`2080`.

    It derives from :class:`~pcapkit.protocols.application.rip.protocol.RIP` by its
    name, as :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6` does from
    :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
    (:ref:`protocol-family-grouping`), but the Version octet of the base's dispatch
    never gives it: its version 1 is RIPv1's, so UDP port 521 binds it instead, as
    port 547 does DHCPv6.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where its Version is not ``1``, as :rfc:`2080#section-2.1` gives it, and IANA
      lists version 0 as one to discard and the others as unassigned;
    * where, inside a frame, its octets on the wire end inside its header, or, for
      a Request or a Response, inside a route table entry.

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule:

    * a must-be-zero field of the header that is not zero (:rfc:`2080#section-2.1`);
    * a route table entry's Prefix Length over 128 (:rfc:`2080#section-2.1`);
    * a Response's entry whose metric is neither in ``1..16`` nor ``0xFF``, the
      next hop's (:rfc:`2080#section-2.1`);
    * a next hop entry whose Route Tag or Prefix Length is not zero
      (:rfc:`2080#section-2.1.1`).

    The body of a command other than Request and Response, which
    :rfc:`2080#section-2.1` gives no format, is kept as the payload. With
    :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, the rules are read
    and built silently, and a message Wireshark marks malformed warns; see the
    :ref:`Mimic Mode table <mimic-mode-ripng>`.

    """

    #: Octets of the message, its payload left out, as :meth:`read` reads them.
    _length: 'int'

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["RIPng for IPv6"]':
        """Name of current protocol."""
        return 'RIPng for IPv6'

    @property
    def info_name(self) -> 'Literal["ripng"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'ripng'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return self._length

    @property
    def command(self) -> 'Enum_RIPngCommand':
        """Command."""
        return self._info.command

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["RIPng"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name.

        """
        return ('RIPng',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RIPng':  # pylint: disable=unused-argument
        """Read RIPng for IPv6.

        Structure of RIPng message [:rfc:`2080`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  command (1)  |  version (1)  |       must be zero (2)        |
           +---------------+---------------+-------------------------------+
           |                                                               |
           ~                 IPv6 prefix (16)                              ~
           |                                                               |
           +---------------------------------------------------------------+
           |         route tag (2)         | prefix len (1)|  metric (1)   |
           +---------------------------------------------------------------+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version is not 1, or if, inside a frame, the
                octets on the wire end inside the header or a route table entry.

        """
        schema = self.__header__
        if not cut_on_its_own(schema, 'version') and schema.version != RIPNG_VERSION:
            raise ProtocolError(f'RIPng: invalid version: {schema.version}')

        command = schema.command
        self._check_framing(RIP_HEADER_LENGTH, command in RIPNG_COMMANDS, length)

        held = self._held(schema, 'entries')
        entries = tuple(self._read_entry(item, index, command,
                                         held is None or held >= RIP_ENTRY_LENGTH * (index + 1))
                        for index, item in enumerate(schema.entries))
        ripng = Data_RIPng(
            command=command,
            version=schema.version,
            reserved=schema.reserved,
            entries=entries,
        )
        if schema.reserved and self._held(schema, 'reserved') is None:
            nonconforming(f'RIPng: must-be-zero field: {schema.reserved:#06x}', mimic=self._mimic('reserved'))

        self._flag_wireshark(length)

        self._length = RIP_HEADER_LENGTH + RIP_ENTRY_LENGTH * len(entries)
        return self._decode_next_layer(ripng, -1, len(self._get_payload()))

    def make(self, *,
             command: 'Enum_RIPngCommand | int' = Enum_RIPngCommand.Request,
             version: 'int' = RIPNG_VERSION,
             reserved: 'int' = 0,
             entries: 'Iterable[Data_RTE | Mapping[str, Any]]' = (),
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_RIPng':
        """Make (construct) packet data.

        Args:
            command: Command.
            version: Version, ``1``.
            reserved: The must-be-zero field after the Version.
            entries: Route table entries, each its data model or a mapping of the
                model's fields, ``prefix``, ``route_tag``, ``prefix_len`` and
                ``metric``; ``::``, ``0``, ``0`` and 16 where not given.
            payload: Octets past the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not 1; if entries are given for a
                command other than Request and Response; if an entry is no mapping,
                or holds other fields; if a field does not fit; or if ``command``
                is a name, a :obj:`bool`, or a member or code its 8 bits cannot
                carry.

        """
        version = self._make_version(version)
        command_ = self._make_index(command, Enum_RIPngCommand, bits=8, name='command')
        items = [self._make_entry(entry, index) for index, entry in enumerate(self._make_items(entries))]
        if items and int(command_) not in RIPNG_COMMANDS:
            raise ProtocolError(f'RIPng: command {int(command_)} carries no entries')
        return Schema_RIPng(
            command=command_,
            version=version,
            reserved=self._make_uint(reserved, bits=16, name='reserved'),
            entries=items,
            payload=payload,
        )

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.ripng <pcapkit.const.reg.apptype.udp.UDP.ripng>`,
            UDP port 521, which
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            binds to this class (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.ripng  # type: ignore[return-value]

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RIPng') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'command': data.command,
            'version': cls._rebuilt_version(data, RIPNG_VERSION),
            'reserved': data.reserved,
            'entries': data.entries,
            'payload': cls._make_payload(data),
        }

    def _read_entry(self, entry: 'Schema_RTE', index: 'int', command: 'int', whole: 'bool') -> 'Data_RTE':
        """Read a route table entry, and check it where the data holds all of it.

        Args:
            entry: The entry just parsed.
            index: Its index.
            command: Its message's command.
            whole: Whether the data holds all of it.

        Returns:
            Its data model.

        Warns:
            ProtocolWarning: Where its Prefix Length is over 128; where, in a
                Response, its metric is neither in ``1..16`` nor ``0xFF``
                (:rfc:`2080#section-2.1`); or where a next hop entry's Route Tag or
                Prefix Length is not zero (:rfc:`2080#section-2.1.1`).

        """
        if whole:
            if entry.prefix_len > RIPNG_PREFIX_LENGTH:
                nonconforming(f'RIPng: entry {index}: invalid prefix length: {entry.prefix_len}',
                              mimic=self._mimic('prefix_len'))
            if command == RIPNG_RESPONSE and entry.metric != RIPNG_NEXT_HOP and not 1 <= entry.metric <= RIP_INFINITY:
                nonconforming(f'RIPng: entry {index}: invalid metric: {entry.metric}', mimic=self._mimic('metric'))
            if entry.metric == RIPNG_NEXT_HOP and (entry.route_tag or entry.prefix_len):
                nonconforming(f'RIPng: entry {index}: next hop with route tag {entry.route_tag} and prefix '
                              f'length {entry.prefix_len}', mimic=self._mimic('next_hop'))
        return Data_RTE(
            prefix=entry.prefix,
            route_tag=entry.route_tag,
            prefix_len=entry.prefix_len,
            metric=entry.metric,
        )

    def _make_entry(self, entry: 'Any', index: 'int') -> 'Schema_RTE':
        """Make a route table entry.

        Args:
            entry: Its data model, or a mapping of the model's fields.
            index: Its index, for the error message.

        Returns:
            Its schema.

        Raises:
            ProtocolError: If ``entry`` is no mapping, holds other fields, or a
                field does not fit.

        """
        name = f'entry {index}'
        given = self._make_mapping(entry, name, {'prefix': '::', 'route_tag': 0, 'prefix_len': 0,
                                                 'metric': RIP_INFINITY})
        return Schema_RTE(
            prefix=self._make_address(given['prefix'], IPv6Address, f'{name} prefix'),
            route_tag=self._make_uint(given['route_tag'], bits=16, name=f'{name} route tag'),
            prefix_len=self._make_uint(given['prefix_len'], bits=8, name=f'{name} prefix length'),
            metric=self._make_uint(given['metric'], bits=8, name=f'{name} metric'),
        )

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept", "refuse"]]':  # pylint: disable=unused-argument
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken, as the Mimic Mode table names it.

        Returns:
            As :data:`~pcapkit.protocols.application.ripng.const.RIPNG_MIMIC`
            lists them: Wireshark reads every value these rules check silently;
            :obj:`None` for DPKT, whose ``UDP`` dispatches no port, and for Scapy,
            whose ``RIPng`` is in :file:`scapy/contrib/ripng.py`, which ``scapy.all``
            does not load.

        """
        return RIPNG_MIMIC.get(config.MIMIC or '')  # type: ignore[return-value]

    def _flag_wireshark(self, length: 'Optional[int]') -> 'None':
        """Warn where Wireshark marks the message malformed, where :data:`~pcapkit.utilities.config.MIMIC` is it.

        Wireshark's ``dissect_ripng`` checks no value. Where it builds a protocol
        tree, as tshark does for ``-V`` or a field, it reads a 20-octet route table
        entry every 20 octets from octet 4, whatever the command, while octets are
        left, and marks the message malformed where one runs past it. The mimic
        replays those reads, and owes that mark as a warning, never a refusal
        (:pr:`3359`).

        Args:
            length: Length of packet data, the octets of the message on the wire
                inside a frame.

        Warns:
            ProtocolWarning: Where Wireshark marks the message malformed, under the
                Wireshark mimic.

        """
        if config.MIMIC != 'wireshark':
            return
        total = len(self._data) if length is None else length
        if self._wireshark_throws(0, 2, total) or self._wireshark_throws(2, RIP_HEADER_LENGTH, total):
            return
        for offset in range(RIP_HEADER_LENGTH, total, RIP_ENTRY_LENGTH):
            if self._wireshark_throws(offset, offset + RIP_ENTRY_LENGTH, total):
                return

    def _make_version(self, version: 'Any') -> 'int':
        """Check that ``version`` is RIPng's, for :meth:`make` to write.

        Args:
            version: The ``version`` given to :meth:`make`.

        Returns:
            ``version``, as a plain :class:`int`.

        Raises:
            ProtocolError: If ``version`` is not ``1``.

        """
        type(self)._check_version(version)
        return int(version)

    @classmethod
    def _check_version(cls, version: 'Any') -> 'None':
        """Check that a parse's ``version`` keyword is RIPng's.

        Args:
            version: The ``version`` keyword.

        Raises:
            ProtocolError: If ``version`` is not ``1``, or is no :obj:`int`, as a
                :obj:`bool` is not.

        """
        if not isinstance(version, int) or isinstance(version, bool) or version != RIPNG_VERSION:
            raise ProtocolError(f'{cls.__name__}: invalid version: {version!r}')
