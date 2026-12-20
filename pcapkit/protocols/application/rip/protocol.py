# -*- coding: utf-8 -*-
"""RIP - Routing Information Protocol
========================================

.. module:: pcapkit.protocols.application.rip.protocol

:mod:`pcapkit.protocols.application.rip.protocol` holds
:class:`~pcapkit.protocols.application.rip.protocol.RIP`, the abstract base of the
Routing Information Protocol (RIP) family [*]_. Each version is a member of its own:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
     - UDP port
   * - 1, 3 to 255
     - :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`
     - :rfc:`1058`, :rfc:`1582`, :rfc:`2091`
     - 520
   * - 2
     - :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`
     - :rfc:`2453`, :rfc:`4822`, :rfc:`1582`, :rfc:`2091`
     - 520
   * - 1
     - :class:`~pcapkit.protocols.application.ripng.protocol.RIPng`
     - :rfc:`2080`
     - 521

Every version opens with the same four octets, Command, Version and two more, but
its entries differ: a RIPv1 entry carries an address and a metric, a RIPv2 entry adds
a route tag, a mask and a next hop, or authenticates the message, and a RIPng entry
carries an IPv6 prefix. UDP port 520 is RIP's in versions 1 and 2, so
:attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` binds
this base there, which picks the member by the Version octet; port 521 binds
:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`, whose version 1 the
octet does not tell from RIPv1's. A version over 2, which IANA has not assigned
[*]_, is RIPv1's to read, the must-be-zero fields of :rfc:`1058` ignored, as
:rfc:`1058#section-3.4` has it read (:rfc:`2453#section-5`). Version 0 is refused,
and behind UDP the message is left :class:`~pcapkit.protocols.misc.raw.protocol.Raw`:
that section has it ignored, its format machine-specific, and IANA lists it as one to
discard.

.. [*] https://en.wikipedia.org/wiki/Routing_Information_Protocol
.. [*] https://www.iana.org/assignments/rip-types/rip-types.xhtml#rip-types-2

.. versionadded:: 1.13.0

"""
import ipaddress
from typing import TYPE_CHECKING, Generic, TypeVar, cast, overload

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_at, field_cut
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.rip.const import (RIP_AUTHENTICATION, RIP_ENTRY_COMMANDS,
                                                     RIP_ENTRY_LENGTH, RIP_EXTENSION_LENGTH,
                                                     RIP_HEADER_LENGTH, RIP_IP_FAMILIES,
                                                     RIP_LATER_VERSIONS, RIP_MAX_ENTRIES, RIP_MIMIC,
                                                     RIP_TRIGGER_COMMANDS, RIP_TRIGGERED_REQUEST,
                                                     RIP_UPDATE_COMMANDS, RIP_UPDATE_REQUEST,
                                                     RIP_UPDATE_VERSION)
from pcapkit.protocols.application.rip.data import Trigger as Data_Trigger
from pcapkit.protocols.application.rip.data import Update as Data_Update
from pcapkit.protocols.application.rip.data import UpdateRequest as Data_UpdateRequest
from pcapkit.protocols.application.rip.schema import Trigger as Schema_Trigger
from pcapkit.protocols.application.rip.schema import Update as Schema_Update
from pcapkit.protocols.application.rip.schema import UpdateRequest as Schema_UpdateRequest
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse, _read_ahead
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.contextvars import constructing, frame_depth
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.application.ripv1.schema import RIPv1 as Schema_RIPv1
    from pcapkit.protocols.application.ripv2.schema import RIPv2 as Schema_RIPv2
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['RIP']

#: An address class :meth:`RIP._make_address` checks a value against.
_AT = TypeVar('_AT', ipaddress.IPv4Address, ipaddress.IPv6Address)

#: Each member's own version and the member, resolved in
#: :meth:`RIP._member_of_version` rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`); RIPv1 reads
#: :data:`~pcapkit.protocols.application.rip.const.RIP_LATER_VERSIONS` too.
_MEMBERS: 'tuple[tuple[int, ModuleDescriptor[RIP]], ...]' = (
    (1, ModuleDescriptor('pcapkit.protocols.application.ripv1.protocol', 'RIPv1')),
    (2, ModuleDescriptor('pcapkit.protocols.application.ripv2.protocol', 'RIPv2')),
)

#: Each member's data model and the member, by which :meth:`RIP.from_data` picks
#: it, as RIPng's version is RIPv1's.
_MODELS: 'tuple[tuple[ModuleDescriptor[Any], ModuleDescriptor[RIP]], ...]' = (
    (ModuleDescriptor('pcapkit.protocols.application.ripv1.data', 'RIPv1'),
     ModuleDescriptor('pcapkit.protocols.application.ripv1.protocol', 'RIPv1')),
    (ModuleDescriptor('pcapkit.protocols.application.ripv2.data', 'RIPv2'),
     ModuleDescriptor('pcapkit.protocols.application.ripv2.protocol', 'RIPv2')),
    (ModuleDescriptor('pcapkit.protocols.application.ripng.data', 'RIPng'),
     ModuleDescriptor('pcapkit.protocols.application.ripng.protocol', 'RIPng')),
)

#: The UDP port registry :meth:`RIP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')


class RIP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in the RIP family.

    - Routing Information Protocol
      (:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`) [:rfc:`1058`]
    - Routing Information Protocol version 2
      (:class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`) [:rfc:`2453`]
    - RIPng for IPv6
      (:class:`~pcapkit.protocols.application.ripng.protocol.RIPng`) [:rfc:`2080`]

    A routing protocol computes the forwarding table rather than forwarding
    packets, so it is a *user* of the stack rather than part of its forwarding
    path. :rfc:`1812#section-7` places it accordingly, titling that chapter
    "APPLICATION LAYER - ROUTING PROTOCOLS" with RIP at §7.1.2. Hence
    :class:`~pcapkit.protocols.application.application.Application` as the base,
    and ``layer == 'Application'``, as for
    :class:`~pcapkit.protocols.application.ospf.protocol.OSPF`. See
    :doc:`/contributing/conventions/protocol-layer-placement`.

    It is abstract, as :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` is, and
    takes the same shape (:ref:`protocol-family-dispatch`): ``version`` names the
    member; without it, octets give the one their Version octet names, and fields
    are refused (:issue:`2574`). :meth:`from_data` reads the class of its data
    model. See :meth:`__new__`.

    Note:
        The subpackage does not track the dispatch tier. RIP is dispatched from
        :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
        at port 520, and RIPng at port 521.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def alias(self) -> 'str':
        """Acronym of current protocol, the first name of its :meth:`id`."""
        return self.id()[0]

    #: NOTE: On the base, as L2TP's is, so a consumer finds ``rip`` whichever
    #: version was on the wire.
    @property
    def info_name(self) -> 'str':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'rip'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["RIP"], Literal["RIPv2"], Literal["RIPng"]]':
        """Index ID of the protocol.

        :rfc:`1058` names the version 1 protocol ``RIP``, without a version, so the
        family's own name doubles as its canonical name, the shape
        :meth:`SNMP.id <pcapkit.protocols.application.snmp.protocol.SNMP.id>` takes.

        Returns:
            Index ID of the protocol, the family name and the RIPv2 and RIPng
            names; each member narrows it to its own canonical name.

        """
        return ('RIP', 'RIPv2', 'RIPng')

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the member whose data
            model ``data`` is.

        Raises:
            ProtocolError: If ``data`` is no member's data model, on this class. A
                :obj:`dict` is refused: its ``version`` does not tell RIPv1 from
                RIPng, and no key does.

        """
        if cls is not RIP:
            return super().from_data(data, **kwargs)
        for model, member in _MODELS:
            if isinstance(data, model.klass):
                return cast('Self', member.klass.from_data(data, **kwargs))
        raise ProtocolError('RIP: invalid data: must be a RIPv1, RIPv2 or RIPng data model')

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.router <pcapkit.const.reg.apptype.udp.UDP.router>`,
            UDP port 520, which RIPv1 and RIPv2 inherit and
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            binds to this base (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.router  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object: the header every version
        opens with, which a message without entries ends with."""
        return 4

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[int]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[int]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[int]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of RIP, ``1`` or ``2``, or one over ``2``, which
                RIPv1 reads (:rfc:`1058#section-3.4`): the member :meth:`__new__`
                picks, which must be this class's own; RIPng's is ``1``.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If no member reads ``version``, or it is not this
                class's own version: that of the member it is or derives from,
                which a subclass outside the members does not have.

        """
        if file is NO_VALUE:
            # NOTE: ``version`` is a field of every member, which ``make`` writes.
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._check_version(version)
        # NOTE: ``_parse``, inline, as the base's ``__init__`` takes no ``version``, and
        # calling ``_parse`` adds a frame per layer (#1610, #2840).
        keywords = self._start_parse(file, layer, protocol, context, {}, fields)
        self.__post_init__(file, length, **keywords)
        self._info.__update__(packet=self.packet.payload)

    @_read_ahead
    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'RIP':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member. Without it, the octets give the
        member their Version octet, the second, names, and fields are refused.
        That member's ``__init__`` then runs with the same arguments. A subclass of
        this class is created as itself.

        Args:
            file: Source packet stream, read here without being consumed where
                it can seek, else read once (:issue:`4072`); omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if no member reads ``version``; if,
                without it, the octets within ``length`` end before the Version
                octet; or if fields come without it.

        """
        if cls is not RIP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(RIP)
        version = kwargs.get('version')
        if version is None:
            size = 2 if length is None else min(length, 2)
            if isinstance(file, bytes):
                head = file[:size]
            else:
                offset = file.tell()
                head = file.read(size)
                file.seek(offset)
            if len(head) < 2:
                raise ProtocolError('RIP: no version in a packet shorter than 2 octets')
            version = head[1]
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[RIP]':
        """The member that reads a ``version`` of the Version octet.

        Args:
            version: Version of RIP.

        Returns:
            :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` for ``1``
            and for one of
            :data:`~pcapkit.protocols.application.rip.const.RIP_LATER_VERSIONS`,
            which :rfc:`1058#section-3.4` has read as version 1, the must-be-zero
            fields of :rfc:`1058` ignored (:rfc:`2453#section-5`), and
            :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` for ``2``.

        Raises:
            ProtocolError: For ``0``, which :rfc:`1058#section-3.4` has ignored, its
                format machine-specific; for one the octet cannot carry; or for one
                that is no :obj:`int`, as a :obj:`bool` or a :obj:`float` is even
                where it equals one.

        """
        if isinstance(version, int) and not isinstance(version, bool):
            own = 1 if version in RIP_LATER_VERSIONS else version
            for number, member in _MEMBERS:
                if own == number:
                    return member.klass
        raise ProtocolError(f'RIP: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the member the ``version`` field names, which stays in
        ``fields``; on another, the class itself, whose :meth:`make` checks it.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing or no member
                reads it.

        """
        if cls is not RIP:
            return cls
        version = fields.get('version')
        if version is None:
            raise ProtocolError('RIP: no version to build with; pass version=1 or version=2')
        return cast('Type[Self]', cls._member_of_version(version))

    @classmethod
    def _check_version(cls, version: 'Any') -> 'None':
        """Check that a parse's ``version`` keyword is this class's own.

        Args:
            version: The ``version`` keyword.

        Raises:
            ProtocolError: If no member reads ``version``; if it names another
                member; or if this class is outside the members, and so has no
                version of its own.

        """
        if issubclass(cls, cls._member_of_version(version)):
            return
        if not issubclass(cls, tuple(member.klass for _, member in _MEMBERS)):
            raise ProtocolError(f'{cls.__name__}: no version of its own to match version={version!r}')
        raise ProtocolError(f'{cls.__name__}: version={version!r} names another member')

    def _make_version(self, version: 'Any') -> 'int':
        """Check that ``version`` is one this class reads, for :meth:`make` to write.

        Args:
            version: The ``version`` given to :meth:`make`.

        Returns:
            ``version``, as a plain :class:`int`.

        Raises:
            ProtocolError: If no member reads ``version``, or it names another member.

        """
        if not isinstance(self, self._member_of_version(version)):
            raise ProtocolError(f'{type(self).__name__}: version={version!r} names another member')
        return int(version)

    @staticmethod
    def _rebuilt_version(data: 'Any', own: 'int') -> 'int':
        """The version a rebuild of ``data`` writes: its own, or ``own`` if the capture ended first.

        A capture that ends before the Version octet leaves it zero, which names no
        member's own version; the rebuild is cut back before the octet, so the
        version it writes is never read (:issue:`2880`).

        Args:
            data: The data model being rebuilt.
            own: The version of the member rebuilding it.

        Returns:
            The version for :meth:`make`.

        """
        record = cut_at(data)
        if record is not None and (record.field == 'command' or record == ('version', 0)):
            return own
        return data.version

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept", "refuse"]]':  # pylint: disable=unused-argument
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken, as the members' Mimic Mode tables name it.

        Returns:
            As :data:`~pcapkit.protocols.application.rip.const.RIP_MIMIC` lists
            them: Wireshark and Scapy read every value these rules check
            silently; :obj:`None` for DPKT, whose ``UDP`` dispatches no port to its
            ``RIP``.

        """
        return RIP_MIMIC.get(config.MIMIC or '')  # type: ignore[return-value]

    @staticmethod
    def _held(schema: 'Schema', name: 'str') -> 'Optional[int]':
        """Octets of the field ``name`` of ``schema`` the data holds.

        Args:
            schema: The header just parsed.
            name: Its field.

        Returns:
            :obj:`None` where the data holds all of it; otherwise how many of its
            octets it holds, as the short read records them, ``0`` for a field the
            data ends before.

        """
        record = cut_at(schema)
        if record is None or not field_cut(schema, name):
            return None
        return record.count if record.field == name else 0

    def _check_framing(self, start: 'int', entries: 'bool', length: 'Optional[int]') -> 'None':
        """Refuse a message the octets on the wire end inside the headers or an entry of.

        Inside a frame, the layers before say how many octets of the message were
        on the wire, the ``length`` its read is given; a capture cut short of them
        is the short read's, which the entries end with.

        Args:
            start: Octets of its headers, the entries' offset.
            entries: Whether its command carries entries.
            length: Length of packet data.

        Raises:
            ProtocolError: If, inside a frame, ``length`` ends before ``start``, or,
                for a command carrying entries, inside an entry.

        """
        if not frame_depth.get() or constructing.get() or length is None:
            return
        if length < start:
            raise ProtocolError(f'{self.alias}: {length} octet(s) on the wire, short of its '
                                f'{start}-octet header')
        if entries and (length - start) % RIP_ENTRY_LENGTH:
            raise ProtocolError(f'{self.alias}: {length - start} octet(s) of entries on the wire, '
                                f'not a whole number of {RIP_ENTRY_LENGTH}-octet entries')

    def _read_extension(self, schema: 'Schema_RIPv1 | Schema_RIPv2') -> 'list[tuple[str, Any]]':
        """Read the header a triggered or update message adds, and check it.

        Args:
            schema: The header just parsed, with the ``trigger``,
                ``update_request`` and ``update`` fields of RIPv1 and RIPv2.

        Returns:
            The key of the data model and its value, for the one present.

        Raises:
            ProtocolError: If an update header's Version is held and is not ``1``,
                which :rfc:`2091` Section 5.1 discards.

        Warns:
            ProtocolWarning: Where an Update Request's must-be-zero octets are not
                zero, or a Flush is neither ``0`` nor ``1`` (:rfc:`2091` Section 5.1).

        """
        trigger = schema.trigger
        if schema.command in RIP_TRIGGER_COMMANDS or isinstance(trigger, Schema):
            return [('trigger', Data_Trigger(sequence=trigger.sequence, fragment=trigger.fragment,
                                             fragments=trigger.fragments))]
        if schema.command == RIP_UPDATE_REQUEST:
            request = schema.update_request
            self._check_update_version(schema, 'update_request', request.version)
            if request.reserved and self._held(schema, 'update_request') is None:
                nonconforming(f'{self.alias}: Update Request: must-be-zero octets: {request.reserved:#08x}',
                              mimic=self._mimic('update_reserved'))
            return [('update_request', Data_UpdateRequest(version=request.version, reserved=request.reserved))]
        if schema.command in RIP_UPDATE_COMMANDS:
            update = schema.update
            self._check_update_version(schema, 'update', update.version)
            held = self._held(schema, 'update')
            if update.flush not in (0, 1) and (held is None or held > 1):
                nonconforming(f'{self.alias}: invalid flush: {update.flush}', mimic=self._mimic('flush'))
            return [('update', Data_Update(version=update.version, flush=update.flush, sequence=update.sequence))]
        return []

    def _make_extension(self, command: 'int', trigger: 'Any', update_request: 'Any',
                        update: 'Any', optional: 'bool' = False) -> 'dict[str, Any]':
        """Make the header a triggered or update message adds.

        Args:
            command: The command made.
            trigger: The ``trigger`` given to :meth:`make`.
            update_request: The ``update_request`` given to :meth:`make`.
            update: The ``update`` given to :meth:`make`.
            optional: Whether ``trigger`` may be given for a Triggered Request, as
                RIPv2 has it (:rfc:`1582` Section 4).

        Returns:
            The schema of each, :obj:`None` for one its command does not carry;
            for one it carries and :meth:`make` was not given, zeros, with an
            update header's Version ``1``.

        Raises:
            ProtocolError: If a header is given for a command that does not carry
                it, or is no mapping of its fields, or a field does not fit.

        """
        made = {'trigger': None, 'update_request': None, 'update': None}  # type: dict[str, Any]
        if command in RIP_TRIGGER_COMMANDS or (optional and command == RIP_TRIGGERED_REQUEST and trigger is not None):
            given = self._make_mapping(trigger, 'trigger', {'sequence': 0, 'fragment': 0, 'fragments': 0})
            made['trigger'] = Schema_Trigger(
                sequence=self._make_uint(given['sequence'], bits=16, name='sequence number'),
                fragment=self._make_uint(given['fragment'], bits=8, name='fragment number'),
                fragments=self._make_uint(given['fragments'], bits=8, name='number of fragments'),
            )
        elif trigger is not None:
            raise ProtocolError(f'{self.alias}: command {command} carries no trigger header')
        if command == RIP_UPDATE_REQUEST:
            given = self._make_mapping(update_request, 'update_request',
                                       {'version': RIP_UPDATE_VERSION, 'reserved': 0})
            made['update_request'] = Schema_UpdateRequest(
                version=self._make_uint(given['version'], bits=8, name='update version'),
                reserved=self._make_uint(given['reserved'], bits=24, name='update reserved'),
            )
        elif update_request is not None:
            raise ProtocolError(f'{self.alias}: command {command} carries no Update Request header')
        if command in RIP_UPDATE_COMMANDS:
            given = self._make_mapping(update, 'update', {'version': RIP_UPDATE_VERSION, 'flush': 0, 'sequence': 0})
            made['update'] = Schema_Update(
                version=self._make_uint(given['version'], bits=8, name='update version'),
                flush=self._make_uint(given['flush'], bits=8, name='flush'),
                sequence=self._make_uint(given['sequence'], bits=16, name='sequence number'),
            )
        elif update is not None:
            raise ProtocolError(f'{self.alias}: command {command} carries no update header')
        return made

    def _check_update_version(self, schema: 'Schema', name: 'str', version: 'int') -> 'None':
        """Refuse an update header whose Version is not the one :rfc:`2091` defines.

        Args:
            schema: The header just parsed.
            name: Its field holding the update header.
            version: That header's Version.

        Raises:
            ProtocolError: If the Version is held and is not ``1``, as
                :rfc:`2091` Section 5.1 has the message discarded.

        """
        held = self._held(schema, name)
        if version != RIP_UPDATE_VERSION and (held is None or held > 0):
            raise ProtocolError(f'{self.alias}: invalid update version: {version}')

    def _check_entries(self, command: 'int', count: 'int', limit: 'int' = RIP_MAX_ENTRIES) -> 'None':
        """Check how many entries a message carries.

        Args:
            command: Its command.
            count: Its entries, an authentication entry left out.
            limit: The most it carries, fewer by one with an authentication entry.

        Warns:
            ProtocolWarning: Where a command carrying entries carries more than
                ``limit`` (:rfc:`1058#section-3.1`, :rfc:`2453#section-4.1`).

        """
        if command in RIP_ENTRY_COMMANDS and count > limit:
            nonconforming(f'{self.alias}: {count} entries, over {limit}', mimic=self._mimic('entries'))

    def _flag_wireshark(self, length: 'Optional[int]') -> 'None':
        """Warn of what Wireshark flags in the message, where :data:`~pcapkit.utilities.config.MIMIC` is it.

        Wireshark's ``dissect_rip`` reads an entry every 20 octets from octet 4,
        whatever the command, until no more than the trailer is left: one of the
        family ``0`` or ``2`` as a route, one of ``0xFFFF`` at octet 4 as
        authentication, whose Auth Data Len, of type ``3``, is the trailer's
        octets, and, after it, one of ``0xFFFF`` with 20 octets left as the
        trailer. It flags an entry of any other family, which
        :rfc:`1058#section-3.1` has skipped and pcapkit reads silently, and marks
        the message malformed where a read runs past it, as one does in every
        message with a header of :rfc:`1582` or :rfc:`2091`, which it does not
        know. The mimic replays those reads, and owes each flag as a warning,
        never a refusal (:pr:`3359`).

        Args:
            length: Length of packet data, the octets of the message on the wire
                inside a frame.

        Warns:
            ProtocolWarning: For each entry Wireshark flags, and where it marks the
                message malformed, under the Wireshark mimic.

        """
        if config.MIMIC != 'wireshark':
            return
        data = self._data
        total = len(data) if length is None else length
        if self._wireshark_throws(0, 2, total):
            return
        offset, trailer, authenticated = RIP_HEADER_LENGTH, 0, False
        while total - offset > trailer:
            if self._wireshark_throws(offset, offset + 2, total):
                return
            family = int.from_bytes(data[offset:offset + 2], 'big')
            if family == RIP_AUTHENTICATION and offset == RIP_HEADER_LENGTH:
                if self._wireshark_throws(offset + 2, offset + 4, total):
                    return
                kind = int.from_bytes(data[offset + 2:offset + 4], 'big')
                if kind == 2 and self._wireshark_throws(offset + 4, offset + RIP_ENTRY_LENGTH, total):
                    return
                if kind == 3:
                    # NOTE: Field by field, as ``dissect_rip_authentication`` reads them, then 16
                    # octets of data, 4 past the RIPv2 Packet Length.
                    if any(self._wireshark_throws(offset + start, offset + end, total)
                           for start, end in ((4, 6), (6, 7), (7, 8), (8, 12), (12, 20))):
                        return
                    digest = offset + int.from_bytes(data[offset + 4:offset + 6], 'big')
                    if self._wireshark_throws(digest, digest + 16, total):
                        return
                    trailer = data[offset + 7]
                authenticated = True
            elif family in RIP_IP_FAMILIES:
                if self._wireshark_throws(offset + 16, offset + RIP_ENTRY_LENGTH, total):
                    return
            elif not (family == RIP_AUTHENTICATION and authenticated and total - offset == RIP_ENTRY_LENGTH):
                anomalous(f'{self.alias}: octet {offset}: unknown address family {family}, which Wireshark flags')
                if self._wireshark_throws(offset, offset + RIP_ENTRY_LENGTH, total):
                    return
            offset += RIP_ENTRY_LENGTH

    def _wireshark_throws(self, start: 'int', end: 'int', total: 'int') -> 'bool':
        """Whether Wireshark throws reading octets ``start`` to ``end``, and warn where it marks the message malformed.

        A read past the octets captured throws, which ends the dissection.
        Wireshark takes it for a capture cut where it ends inside the message,
        and marks the message malformed where it runs past it; one starting past
        the octets captured is judged by its start (``validate_offset``,
        :file:`tvbuff.c`).

        Args:
            start: The read's first octet.
            end: The octet after its last.
            total: Octets of the message, on the wire inside a frame.

        Returns:
            Whether the read throws.

        Warns:
            ProtocolWarning: Where Wireshark marks the message malformed.

        """
        held = min(len(self._data), total)
        bound = start if start > held else end
        if bound <= held:
            return False
        if bound > total:
            anomalous(f'{self.alias}: a read of octets {start} to {end - 1} runs past the {total}-octet '
                      'message, which Wireshark marks malformed')
        return True

    def _make_mapping(self, value: 'Any', name: 'str', defaults: 'dict[str, Any]') -> 'dict[str, Any]':
        """Read the fields of a header or an entry given to :meth:`make`.

        Args:
            value: Its data model, a mapping of its fields, or :obj:`None` for
                ``defaults``.
            name: Its keyword, for the error message.
            defaults: The value of each field it may leave out.

        Returns:
            Each field of ``defaults``, as given or by default.

        Raises:
            ProtocolError: If ``value`` is no mapping, or holds a key that is not
                one of ``defaults``.

        """
        if value is None:
            return dict(defaults)
        if not hasattr(value, 'keys') or not hasattr(value, 'get'):
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        unknown = sorted(key for key in value.keys() if key not in defaults and not key.startswith('__'))
        if unknown:
            raise ProtocolError(f'{self.alias}: invalid {name}: unknown field(s) {", ".join(unknown)}')
        return {key: value.get(key, default) for key, default in defaults.items()}

    def _make_items(self, entries: 'Any') -> 'list[Any]':
        """Check that the ``entries`` given to :meth:`make` are a sequence of entries.

        Args:
            entries: The ``entries`` given.

        Returns:
            Them, as a :obj:`list`.

        Raises:
            ProtocolError: If ``entries`` is a mapping, a string or not iterable.

        """
        if isinstance(entries, (bytes, bytearray, str)) or hasattr(entries, 'keys'):
            raise ProtocolError(f'{self.alias}: invalid entries: {entries!r}')
        try:
            return list(entries)
        except TypeError:
            raise ProtocolError(f'{self.alias}: invalid entries: {entries!r}') from None

    def _make_address(self, value: 'Any', klass: 'Type[_AT]', name: 'str') -> '_AT':
        """Check an address given to :meth:`make`.

        Args:
            value: The address, as an :mod:`ipaddress` object, its text, its packed
                octets or an :class:`int`.
            klass: Its class, :class:`~ipaddress.IPv4Address` or
                :class:`~ipaddress.IPv6Address`.
            name: Its field, for the error message.

        Returns:
            The address.

        Raises:
            ProtocolError: If ``value`` is a :obj:`bool` or no address of ``klass``.

        """
        if isinstance(value, bool):
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        try:
            return klass(value)
        except (TypeError, ValueError):
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}') from None

    @staticmethod
    def _extension_length(schema: 'Schema_RIPv1 | Schema_RIPv2') -> 'int':
        """Octets of the header a triggered or update message adds, ``0`` for none.

        Args:
            schema: The header just parsed.

        Returns:
            :data:`~pcapkit.protocols.application.rip.const.RIP_EXTENSION_LENGTH`,
            or ``0``.

        """
        present = (schema.trigger, schema.update_request, schema.update)
        return RIP_EXTENSION_LENGTH if any(isinstance(value, Schema) for value in present) else 0
