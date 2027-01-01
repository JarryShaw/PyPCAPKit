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
from pcapkit.protocols.family import VersionedBase
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.protocol import _PT, _ST

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Literal, Mapping, Optional, Type

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName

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


class L2TP(VersionedBase[_PT, _ST], Link[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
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

    .. versionchanged:: 1.13.0

       A stream that cannot seek is read once to pick the member, which parses
       those octets, rather than raising :exc:`OSError` (:issue:`4072`).

    """

    __members__ = tuple(member for _, member in _MEMBERS)
    __versions__ = _MEMBERS
    #: The first word, whose bits 12 to 15 are the version nibble.
    __version_head__ = 2
    __from_data__ = 'version'
    __version_field__ = True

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
                     layer: 'Layer | str | None' = ...,
                     protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[1, 2, 3]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[1, 2, 3]]' = None,
                 layer: 'Layer | str | None' = None,
                 protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = None,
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

        .. versionchanged:: 1.13.0

           ``layer`` and ``protocol`` are typed as for :meth:`Protocol.__init__
           <pcapkit.protocols.protocol.Protocol.__init__>` (:issue:`4456`).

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

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _version_of(cls, head: 'bytes', context: 'Any') -> 'int':  # pylint: disable=unused-argument
        """The version nibble, bits 12 to 15 of ``head``, ``9`` read as ``1``.

        Args:
            head: The packet's first word.
            context: The ``context`` of the parse, which L2TP does not read.

        Returns:
            The version, which :meth:`_member_of_version` then checks.

        """
        version = head[1] & 0x0F
        # NOTE: L2F's Ver is the nibble's low three bits, under its C flag (RFC 2341 Section 4.2.2).
        return 1 if version == 9 else version
