# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""BSD Loopback Encapsulation
================================

.. module:: pcapkit.protocols.link.loopback.protocol

:mod:`pcapkit.protocols.link.loopback.protocol` contains
:class:`~pcapkit.protocols.link.loopback.protocol.Loopback`
only, which implements the extractor for the BSD loopback
encapsulation [*]_ of ``LINKTYPE_NULL`` and ``LINKTYPE_LOOP``,
whose structure is described as below:

.. table::

   ====== ===== =================== ===================================
   Octets Bits  Name                Description
   ====== ===== =================== ===================================
   0          0 ``loopback.family`` Address Family (Internet Layer)
   ====== ===== =================== ===================================

.. [*] https://www.tcpdump.org/linktypes/LINKTYPE_NULL.html

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.link.loopback.protocol.family_byteorder``, now
   :func:`pcapkit.corekit.schema.byteorder.family_byteorder` (:issue:`2897`).

"""
import collections
import sys
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.byteorder import family_byteorder
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.loopback.data import Loopback as Data_Loopback
from pcapkit.protocols.link.loopback.schema import Loopback as Schema_Loopback
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import IO, Any, ClassVar, DefaultDict, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['Loopback']


class Loopback(Link[Data_Loopback, Schema_Loopback],
               schema=Schema_Loopback, data=Data_Loopback):
    """This class implements BSD Loopback Encapsulation.

    The header is one 4-octet address family, in the byte order of the host
    that captured the packet for ``LINKTYPE_NULL`` and in network byte order
    for ``LINKTYPE_LOOP``. Which link type a frame was captured under is the
    ``alias`` it was dispatched with; for ``LINKTYPE_NULL``, which a frame
    parsed on its own is read as, the byte order is read from the octets
    themselves (see :func:`~pcapkit.corekit.schema.byteorder.family_byteorder`).
    Either way it is kept in :attr:`~pcapkit.protocols.protocol.Protocol.info`, and
    :meth:`from_data <pcapkit.protocols.link.link.Link.from_data>`
    reads the family back in that byte order rather than inferring it again.

    The address families are those of the BSD socket API, whose ``AF_INET6``
    differs between the BSDs, so each of its values is read as IPv6. This class
    supports parsing of the following protocols, which are registered in the
    :attr:`self.__proto__ <pcapkit.protocols.link.loopback.protocol.Loopback.__proto__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Index
         - Protocol
       * - 2
         - :class:`pcapkit.protocols.internet.ipv4.protocol.IPv4`
       * - 24
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`
       * - 28
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`
       * - 30
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`

    Any other family is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.protocol.Protocol._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by
    #: address family rather than by EtherType, so this class keeps a registry
    #: of its own instead of sharing :attr:`Link.__proto__
    #: <pcapkit.protocols.link.link.Link.__proto__>`; an entry is registered with
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_loopback`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            2:  ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
            24: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
            28: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
            30: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
        },
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: Width in bits of the 4-octet address family a key of :attr:`__proto__` is
    #: read from, against which a registrar checks one (:issue:`3777`). No enum
    #: names the families, so its registrar takes a bare :class:`int` alone
    #: (:issue:`2511`).
    __proto_bits__: 'ClassVar[int]' = 32

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["BSD Loopback Encapsulation"]':
        """Name of current protocol."""
        return 'BSD Loopback Encapsulation'

    @property
    def length(self) -> 'Literal[4]':
        """Header length of current protocol."""
        return 4

    @property
    def protocol(self) -> 'int':  # type: ignore[override]
        """Address family of next layer protocol."""
        return self._info.family

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, alias: 'Optional[int]' = None,
             byteorder: 'Optional[Literal["big", "little"]]' = None,
             **kwargs: 'Any') -> 'Data_Loopback':  # pylint: disable=unused-argument
        """Read BSD Loopback Encapsulation.

        Structure of the BSD loopback header:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Address Family                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            alias: Link type the frame was dispatched under, as
                :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame` and
                :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` pass it;
                ``LINKTYPE_LOOP`` reads the family in network byte order, and
                anything else as ``LINKTYPE_NULL``.
            byteorder: Byte order to read the family in, ahead of ``alias``.
                :meth:`make` is handed the one
                :attr:`~pcapkit.protocols.protocol.Protocol.info` holds by
                :meth:`from_data <pcapkit.protocols.link.link.Link.from_data>`,
                and it reaches here too, so a rebuild reads the family as it was
                parsed rather than inferring it again.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If ``byteorder`` is neither ``'big'`` nor
                ``'little'``.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        if byteorder is None:
            _byte = family_byteorder(schema.family, alias)
        elif byteorder in ('big', 'little'):
            _byte = byteorder
        else:
            raise ProtocolError(f'Loopback: invalid byte order: {byteorder!r}')
        _family = int.from_bytes(schema.family, _byte)

        loopback = Data_Loopback(
            family=_family,
            byteorder=_byte,
        )
        return self._decode_next_layer(loopback, _family, length - self.length)

    def make(self, *,
             family: 'int' = 2,
             byteorder: 'Literal["big", "little"]' = sys.byteorder,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_Loopback':
        """Make (construct) packet data.

        Args:
            family: Address family, e.g. 2 for IPv4.
            byteorder: Byte order to write the address family in, by default
                this host's, as a capture of its own loopback interface does.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``byteorder`` is neither ``'big'`` nor
                ``'little'``, or ``family`` is not an :obj:`int` (a
                :obj:`bool` included, :issue:`2289`) or does not fit in 4
                octets.

        """
        if byteorder not in ('big', 'little'):
            raise ProtocolError(f'Loopback: invalid byte order: {byteorder!r}')
        # NOTE: ``_make_uint`` refuses a ``bool``, which would otherwise pack
        # as address family 1 (#2289).
        family = self._make_uint(family, bits=32, name='address family')

        return Schema_Loopback(
            family=self._make_pack(family, size=4, lilendian=byteorder == 'little'),
            payload=payload,
        )

    @classmethod
    def register(cls, code: 'int', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
        r"""Register a new protocol class for an address family.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: BSD address family
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Important:
            This overrides :meth:`Link.register
            <pcapkit.protocols.link.link.Link.register>` because
            :attr:`self.__proto__ <Loopback.__proto__>` is keyed by address
            family rather than by EtherType (:issue:`2511`).

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this address family is
                already registered and the incumbent differs from the
                replacement; the message names both. See :meth:`Protocol.register
                <pcapkit.protocols.protocol.Protocol.register>` for the guard,
                and for the shipped descriptor a restore puts back (:issue:`1504`).

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'address family {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def index_member(cls) -> 'Enum_LinkType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `tcpdump`_ link-layer
            header types. ``LINKTYPE_LOOP`` (108) is dispatched here as well.

        .. _tcpdump: https://www.tcpdump.org/linktypes.html

        """
        return Enum_LinkType.NULL  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    @overload  # pragma: no cover
    def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                 byteorder: "Optional[Literal['big', 'little']]" = ...,
                 layer: 'Optional[str]' = ...,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                 ) -> 'None': ...
    @overload  # pragma: no cover
    def __init__(self, *, byteorder: "Optional[Literal['big', 'little']]" = ...,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None': ...

    # NOTE: The ignore is the one on ``Protocol.__init__``, for ``**fields`` against ``/`` (#3081).
    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # type: ignore[misc] # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 byteorder: "Optional[Literal['big', 'little']]" = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            byteorder: Byte order to read the family in, as :meth:`read` takes it;
                :obj:`None` guesses it.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        .. versionchanged:: 1.8.0

           Declares ``byteorder``, its only parse keyword besides the stops
           and the context (:issue:`2840`).

        """
        if file is NO_VALUE:
            if byteorder is not None:
                fields['byteorder'] = byteorder
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        # NOTE: ``_parse``, inline, so a parse adds no frame per layer (#1610).
        keywords = self._start_parse(file, layer, protocol, context, {'byteorder': byteorder}, fields)
        self.__post_init__(file, length, **keywords)
        self._info.__update__(packet=self.packet.payload)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_Loopback') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'family': data.family,
            'byteorder': data.byteorder,
            'payload': cls._make_payload(data),
        }
