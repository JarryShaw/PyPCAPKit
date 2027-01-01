# -*- coding: utf-8 -*-
"""IP - Internet Protocol
============================

.. module:: pcapkit.protocols.internet.ip.protocol

:mod:`pcapkit.protocols.internet.ip.protocol` contains
:class:`~pcapkit.protocols.internet.ip.protocol.IP` only,
which is a base class for Internet Protocol (IP)
protocol family [*]_, e.g.
:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` and
:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`.

.. [*] https://en.wikipedia.org/wiki/Internet_Protocol

.. versionchanged:: 1.6.0

   Constructing :class:`~pcapkit.protocols.internet.ip.protocol.IP` and its
   :meth:`~pcapkit.protocols.internet.ip.protocol.IP.from_data` give
   :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` or
   :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`, where they raised
   :exc:`TypeError`. The ``version`` keyword names the member; without it,
   octets give the one their Version field names, and fields are refused
   (:issue:`2574`).

"""
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.family import VersionedBase
from pcapkit.protocols.internet.internet import Internet
from pcapkit.protocols.protocol import _PT, _ST

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Literal, Mapping, Optional, Type

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName

__all__ = ['IP']

#: The members, resolved on first use rather than imported, as each imports
#: this module (:issue:`2771`).
_IPV4: 'ModuleDescriptor[IP]' = ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4')
_IPV6: 'ModuleDescriptor[IP]' = ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6')


class IP(VersionedBase[_PT, _ST], Internet[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Base class for the IP protocol family.

    - Internet Protocol version 4 (:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`) [:rfc:`791`]
    - Internet Protocol version 6 (:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`) [:rfc:`8200`]

    The IPsec protocols (:class:`~pcapkit.protocols.internet.ah.protocol.AH` and
    :class:`~pcapkit.protocols.internet.esp.protocol.ESP`) derive from
    :class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec` instead.

    It dispatches on both paths, never giving an instance of this class
    (:issue:`2574`). ``version`` names the member; without it, octets give the
    one their Version field names, and fields are refused, since no field
    picks a member. :meth:`from_data` reads the ``version`` of its data. See
    :meth:`__new__`.

    .. versionchanged:: 1.13.0

       A stream that cannot seek is read once to pick the member, which parses
       those octets, rather than raising :exc:`OSError` (:issue:`4072`).

    """

    #: ``version``, which names the member and which :meth:`make` does not
    #: take, as a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    __members__ = (_IPV4, _IPV6)
    __versions__ = ((4, _IPV4), (6, _IPV6))
    #: The octet whose first four bits are the Version field.
    __version_head__ = 1
    __from_data__ = 'version'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["IPv4"], Literal["IPv6"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('IPv4', 'IPv6')

    ##########################################################################
    # Data models.
    ##########################################################################

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[4, 6]]' = ...,
                     layer: 'Layer | str | None' = ...,
                     protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[4, 6]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[4, 6]]' = None,
                 layer: 'Layer | str | None' = None,
                 protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of IP, ``4`` or ``6``: the member :meth:`__new__`
                picks, which must be this class's own.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`: on
                :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`, a field
                given no ``file``.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If ``version`` names neither member, or is not this
                class's own version: that of the member it is or derives from,
                which a subclass outside the members does not have.

        .. versionchanged:: 1.8.0

           ``version`` is checked against the member, as :meth:`from_fields`
           checks it (:issue:`2840`).

        .. versionchanged:: 1.13.0

           ``layer`` and ``protocol`` are typed as for :meth:`Protocol.__init__
           <pcapkit.protocols.protocol.Protocol.__init__>` (:issue:`4456`).

        """
        if file is NO_VALUE:
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._check_version(version)
        # NOTE: ``_parse``, as the base's ``__init__`` takes no ``version`` (#2840).
        self._parse(file, length, fields, layer=layer, protocol=protocol, context=context)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _version_of(cls, head: 'bytes', context: 'Any') -> 'int':  # pylint: disable=unused-argument
        """The Version field, the first four bits of ``head``.

        Args:
            head: The packet's first octet.
            context: The ``context`` of the parse, which IP does not read.

        Returns:
            The version, which :meth:`_member_of_version` then checks.

        """
        return head[0] >> 4
