# -*- coding: utf-8 -*-
"""L2TP - Layer Two Tunnelling Protocol
==========================================

.. module:: pcapkit.protocols.link.l2tp.protocol

:mod:`pcapkit.protocols.link.l2tp.protocol` contains
:class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` only, an abstract base class for the
Layer Two Tunnelling Protocol family [*]_. The concrete versions live in modules
of their own:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
   * - L2F
     - :class:`~pcapkit.protocols.link.l2f.protocol.L2F`
     - :rfc:`2341`
   * - L2TPv2
     - :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`
     - :rfc:`2661`
   * - L2TPv3
     - :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`
     - :rfc:`3931`

The base carries **no header parsing**, as
:class:`~pcapkit.protocols.internet.ip.protocol.IP` carries none for its family: the
versions share only a version nibble at bits 12-15 of the first 16-bit word, so a
base that parsed further would impose one version's layout on all of them.

L2F
---

**L2F** [:rfc:`2341`] is reached when the version nibble reads ``1`` or ``9``. It is
*not* an earlier version of L2TP: :rfc:`2661` §3.1 requires ``Ver`` to be 2 and
reserves the value 1 "to permit detection of L2F packets should they arrive
intermixed with L2TP packets". L2F is a separate protocol with its own header, so it
is :class:`~pcapkit.protocols.link.l2f.protocol.L2F`, the canonical name, carrying
``L2TPv1`` only as an alias in its
:meth:`~pcapkit.protocols.link.l2f.protocol.L2F.id`: canonical name first, alias
second, since callers take element zero as canonical. Its ``Ver`` is the low three
bits of the nibble, under its ``C`` flag (:rfc:`2341` §4.2.2), so ``9`` is a
checksummed L2F packet's.

Selecting a Version
-------------------

Constructing the base gives the member its ``version`` field names, from octets
or from fields; without it, octets give the one their version nibble names, and
fields are refused, since no field picks a member (:issue:`2574`).
:meth:`L2TP._member_of_version <pcapkit.protocols.link.l2tp.protocol.L2TP._member_of_version>`
maps ``1`` to :class:`~pcapkit.protocols.link.l2f.protocol.L2F`, ``2`` to
:class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` and ``3`` to
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`, and refuses any other version,
for that field, for the nibble and for the data
:meth:`L2TP.from_data <pcapkit.protocols.link.l2tp.protocol.L2TP.from_data>` is handed;
the nibble ``9`` is read as ``1``. Each member's ``read`` **checks** its version as well
and refuses any but its own.

UDP port 1701, which :rfc:`3931` §4.1.2 shares with v2, binds this base, which makes
the switch as it is constructed. Over IP protocol 115 there is no nibble to switch on:
a v3 data message opens with its Session ID, *"free of any restrictions imposed by
coexistence with L2TPv2 and L2F"* (§4.1.1.1), so 115 binds
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` itself (:issue:`548`).

.. [*] https://en.wikipedia.org/wiki/Layer_2_Tunneling_Protocol

"""
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['L2TP']

#: Each version and the member that reads it, resolved in
#: :meth:`L2TP._member_of_version` rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS: 'tuple[tuple[int, ModuleDescriptor[L2TP]], ...]' = (
    (1, ModuleDescriptor('pcapkit.protocols.link.l2f.protocol', 'L2F')),
    (2, ModuleDescriptor('pcapkit.protocols.link.l2tpv2.protocol', 'L2TPv2')),
    (3, ModuleDescriptor('pcapkit.protocols.link.l2tpv3.protocol', 'L2TPv3')),
)

#: The UDP port registry :meth:`L2TP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')


class L2TP(Link[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in L2TP family.

    - Layer Two Forwarding Protocol
      (:class:`~pcapkit.protocols.link.l2f.protocol.L2F`) [:rfc:`2341`]
    - Layer Two Tunnelling Protocol version 2
      (:class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`) [:rfc:`2661`]
    - Layer Two Tunnelling Protocol version 3
      (:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`) [:rfc:`3931`]

    It is abstract for the same mechanical reason
    :class:`~pcapkit.protocols.internet.ip.protocol.IP` is:
    :attr:`~pcapkit.protocols.protocol.Protocol.name` and
    :meth:`~pcapkit.protocols.protocol.Protocol.read` are both declared
    abstract by :class:`~pcapkit.protocols.protocol.ProtocolBase` and neither is
    defined here, so no instance of it exists. Bind a version, never this class.

    It dispatches on both paths, never giving an instance of this class
    (:issue:`2574`). The ``version`` field names the member; without it, octets
    give the one their version nibble names, and fields are refused.
    :meth:`from_data` reads the ``version`` of its data. See :meth:`__new__`.

    .. versionchanged:: 1.5.0

       Became an abstract base for the family; its version-2 parsing moved to
       :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`.

    .. versionchanged:: 1.6.0

       Constructing it and :meth:`from_data` give
       :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2`, where they raised
       :exc:`TypeError`. The ``version`` field names the member; without it,
       octets give the one their version nibble names, and fields are refused
       (:issue:`2574`).

    .. versionchanged:: 1.12.0

       Version ``3`` names :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`,
       UDP port 1701 binds this base, and :meth:`index_member` is that port
       (:issue:`2976`). Version ``1``, and the nibbles ``1`` and ``9``, name
       :class:`~pcapkit.protocols.link.l2f.protocol.L2F` (:issue:`3011`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    #: NOTE: Declared on the base, and so shared by every version, deliberately.
    #: This is the key the parsed datagram appears under, and a consumer wants
    #: ``udp.l2tp`` whichever version was on the wire -- the version is reported
    #: by :attr:`~pcapkit.protocols.protocol.Protocol.alias` instead. Left to
    #: the class-name default it would read ``l2tpv2``, ``l2tpv3`` and so on, and
    #: every consumer would have to know the version to find the data.
    @property
    def info_name(self) -> 'Literal["l2tp"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'l2tp'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["L2TP"], Literal["L2F"], Literal["L2TPv2"], Literal["L2TPv3"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol -- the family name, then every member in
            it, as :meth:`VLAN.id <pcapkit.protocols.link.vlan.protocol.VLAN.id>`
            does for its own family.

        .. versionchanged:: 1.12.0

           Lists :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`
           (:issue:`2976`) and :class:`~pcapkit.protocols.link.l2f.protocol.L2F`
           (:issue:`3011`).

        """
        return ('L2TP', 'L2F', 'L2TPv2', 'L2TPv3')

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the member the
            ``version`` of ``data`` names.

        Raises:
            ProtocolError: If no member reads that ``version``, on this class.

        """
        if cls is not L2TP:
            return super().from_data(data, **kwargs)
        member = cls._member_of_version(data.get('version'))
        return cast('Self', member.from_data(data, **kwargs))

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.l2tp <pcapkit.const.reg.apptype.udp.UDP.l2tp>`,
            UDP port 1701, which
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            binds to this base (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        .. versionchanged:: 1.12.0

           Returns UDP port 1701, where it raised
           :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` (:issue:`2976`).

        """
        return _UDP.klass.l2tp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[1, 2, 3]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[1, 2, 3]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[1, 2, 3]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of L2TP, ``1``, ``2`` or ``3``: the member
                :meth:`__new__` picks, which must be this class's own.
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

        .. versionchanged:: 1.8.0

           Declares ``version``, checked against the member, where it was
           handed on unread to the hooks (:issue:`2840`).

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

    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'L2TP':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member. Without it, the octets give the
        member the version nibble, bits 12 to 15 of their first word, names, ``9``
        naming L2F as ``1`` does, and fields are refused. That member's
        ``__init__`` then runs with the same arguments. A subclass of this class is
        created as itself.

        Args:
            file: Source packet stream, read here without being consumed;
                omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if no member reads ``version``; if,
                without it, the octets are shorter than the first word or no member
                reads their version; or if fields come without it.

        """
        if cls is not L2TP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(L2TP)
        version = kwargs.get('version')
        if version is None:
            if isinstance(file, bytes):
                head = file[:2]
            else:
                offset = file.tell()
                head = file.read(2)
                file.seek(offset)
            if len(head) < 2:
                raise ProtocolError('L2TP: no version in a packet shorter than 2 octets')
            version = head[1] & 0x0F
            # NOTE: L2F's Ver is the nibble's low three bits, under its C flag (RFC 2341 Section 4.2.2).
            if version == 9:
                version = 1
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[L2TP]':
        """The member that reads a ``version`` of the version nibble.

        Args:
            version: Version of L2TP.

        Returns:
            :class:`~pcapkit.protocols.link.l2f.protocol.L2F` for ``1``,
            :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` for ``2`` and
            :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` for ``3``.

        Raises:
            ProtocolError: For any other ``version``, or one that is no
                :obj:`int`, as a :obj:`bool` or a :obj:`float` is even where it
                equals one.

        .. versionchanged:: 1.12.0

           ``3`` names :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`
           (:issue:`2976`), and ``1`` :class:`~pcapkit.protocols.link.l2f.protocol.L2F`
           (:issue:`3011`).

        """
        if isinstance(version, int) and not isinstance(version, bool):
            for number, member in _MEMBERS:
                if version == number:
                    return member.klass
        raise ProtocolError(f'L2TP: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the member the ``version`` field names, which stays in
        ``fields``; on another, the class itself.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing or no member
                reads it; if, on a member, ``version`` names another member.

        .. versionadded:: 1.8.0

        .. versionchanged:: 1.12.0

           A member refuses a ``version`` naming another member (:issue:`2976`).

        """
        if cls is not L2TP:
            # NOTE: Only a version naming a member is checked: a cut header's rebuild carries
            # one no member reads, which ``make`` writes as given.
            version = fields.get('version')
            if (isinstance(version, int) and not isinstance(version, bool)
                    and any(version == number for number, _ in _MEMBERS)
                    and issubclass(cls, tuple(member.klass for _, member in _MEMBERS))):
                cls._check_version(version)
            return cls
        version = fields.get('version')
        if version is None:
            raise ProtocolError('L2TP: no version to build with; pass version=1 or version=2 or version=3')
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

        .. versionadded:: 1.12.0

        """
        if issubclass(cls, cls._member_of_version(version)):
            return
        if not issubclass(cls, tuple(member.klass for _, member in _MEMBERS)):
            raise ProtocolError(f'{cls.__name__}: no version of its own to match version={version!r}')
        raise ProtocolError(f'{cls.__name__}: version={version!r} names another member')
