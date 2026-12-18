# -*- coding: utf-8 -*-
"""BGP - Border Gateway Protocol
===================================

.. module:: pcapkit.protocols.application.bgp.protocol

:mod:`pcapkit.protocols.application.bgp.protocol` holds
:class:`~pcapkit.protocols.application.bgp.protocol.BGP`, the abstract base of the
Border Gateway Protocol (BGP) family [*]_ at TCP port 179
(:rfc:`4271#section-8.2.1`), and
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext`, the session state
its members read messages under. Each version is a member of its own, named as
Appendix 3 of :rfc:`1267` names them:

.. list-table::
   :header-rows: 1

   * - Version
     - Class
     - Specification
   * - 2
     - :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`
     - :rfc:`1163`
   * - 3
     - :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`
     - :rfc:`1267`
   * - 4
     - :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`
     - :rfc:`4271`

TCP port 179 binds this base, which picks the member: a message carries its
Version in an OPEN alone (:rfc:`1163#section-4.2`, :rfc:`1267#section-4.2`,
:rfc:`4271#section-4.2`), so an OPEN gives the member of its Version, and another
message the one the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names, else
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`.

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol

.. versionadded:: 1.13.0

"""
from collections.abc import Mapping
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.bgp.message_header_error import MessageHeaderError as Enum_MessageHeaderError
from pcapkit.const.bgpv2.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgpv2.update_message_error import UpdateMessageError as Enum_UpdateMessageError
from pcapkit.corekit.context import ContextRegistry, ProtocolContext
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.bgp.const import (BGP_CLASSES, BGP_CLASSFUL_RESERVED,
                                                     BGP_HEADER_LENGTH, BGP_MARKER, BGP_MAX_LENGTH)
from pcapkit.protocols.application.bgp.data import Notification as Data_Notification
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    import ipaddress
    from typing import IO, Any, Callable, Iterable, Optional, Type

    from aenum import IntEnum
    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.application.bgpv2.data import BGPv2 as Data_BGPv2
    from pcapkit.protocols.application.bgpv2.schema import BGPv2 as Schema_BGPv2
    from pcapkit.protocols.application.bgpv3.data import BGPv3 as Data_BGPv3
    from pcapkit.protocols.application.bgpv3.schema import BGPv3 as Schema_BGPv3
    from pcapkit.protocols.application.bgpv4.data import BGPv4 as Data_BGPv4
    from pcapkit.protocols.application.bgpv4.schema import BGPv4 as Schema_BGPv4
    from pcapkit.protocols.protocol import ProtocolBase

    #: What an engine does with a value breaking a rule, as :meth:`BGP._mimic` picks
    #: it for a member: reads it silently, refuses it, or flags it.
    Verdict = Optional[Literal['accept', 'refuse']]

__all__ = ['BGP', 'BGPContext']

#: The TCP port registry :meth:`BGP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_TCP: 'ModuleDescriptor[AppType_TCP]' = ModuleDescriptor('pcapkit.const.reg.apptype.tcp', 'TCP')

#: Each member's own version and the member, resolved in
#: :meth:`BGP._member_of_version` rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS: 'tuple[tuple[int, ModuleDescriptor[BGP]], ...]' = (
    (2, ModuleDescriptor('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2')),
    (3, ModuleDescriptor('pcapkit.protocols.application.bgpv3.protocol', 'BGPv3')),
    (4, ModuleDescriptor('pcapkit.protocols.application.bgpv4.protocol', 'BGPv4')),
)

#: Each member's data model and the member, by which :meth:`BGP.from_data` picks
#: it, as no data model carries the version.
_MODELS: 'tuple[tuple[ModuleDescriptor[Any], ModuleDescriptor[BGP]], ...]' = (
    (ModuleDescriptor('pcapkit.protocols.application.bgpv2.data', 'BGPv2'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2')),
    (ModuleDescriptor('pcapkit.protocols.application.bgpv3.data', 'BGPv3'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv3.protocol', 'BGPv3')),
    (ModuleDescriptor('pcapkit.protocols.application.bgpv4.data', 'BGPv4'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv4.protocol', 'BGPv4')),
)


class BGPContext(ProtocolContext):
    """The session state BGP messages are read under, which their octets do not carry.

    A session's version is in its OPEN messages alone (:class:`BGP`), and the
    capabilities both speakers of a BGP-4 session advertise in theirs settle the
    octets of an AS number (:rfc:`6793#section-4`), the Length a message other
    than an OPEN or a KEEPALIVE may take (:rfc:`8654#section-4`), and the address
    families whose prefixes carry a Path Identifier (:rfc:`7911#section-3`).
    Nothing is learned from the OPENs: a capture need not hold them, a capability
    takes both speakers to be in effect, and one context covers every session of
    a parse or an extraction. So the state is the caller's to give, and
    :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` reads without it
    as its module has it.

    Args:
        version: Version of the messages other than an OPEN, which picks their
            member; :obj:`None` if not known.
        four_octet_as: Whether AS numbers are of four octets; :obj:`None` if not
            known.
        extended_message: Whether the BGP Extended Message capability is in
            effect; :obj:`None` if not known.
        add_path: The ``(AFI, SAFI)`` pairs whose prefixes carry a Path
            Identifier.

    Raises:
        ProtocolError: If ``version`` is no member's, or ``four_octet_as`` or
            ``extended_message`` is neither a :obj:`bool` nor :obj:`None`, or an
            entry of ``add_path`` is no pair of an AFI and a SAFI.

    Note:
        A rebuild reads a value its parse kept as raw octets as the parse did only
        under the same context, and a further message in a segment is rebuilt
        without one.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def version(self) -> 'Optional[int]':
        """Version of the messages other than an OPEN; :obj:`None` if not known."""
        return self.__version__

    @property
    def four_octet_as(self) -> 'Optional[bool]':
        """Whether AS numbers are of four octets; :obj:`None` if not known."""
        return self.__four_octet_as__

    @property
    def extended_message(self) -> 'Optional[bool]':
        """Whether the BGP Extended Message capability is in effect; :obj:`None` if not known."""
        return self.__extended_message__

    @property
    def add_path(self) -> 'frozenset[tuple[int, int]]':
        """The ``(AFI, SAFI)`` pairs whose prefixes carry a Path Identifier."""
        return self.__add_path__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["BGP"], Literal["BGP-3"], Literal["BGP-4"]]':
        """Index ID of the protocol this context applies to."""
        return ('BGP', 'BGP-3', 'BGP-4')

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *, version: 'Optional[int]' = None, four_octet_as: 'Optional[bool]' = None,
                 extended_message: 'Optional[bool]' = None, add_path: 'Iterable[tuple[int, int]]' = ()) -> 'None':
        if version is not None and (isinstance(version, bool) or not isinstance(version, int)
                                    or version not in {number for number, _ in _MEMBERS}):
            raise ProtocolError(f'BGP: invalid version: {version!r}')
        for name, value in (('four_octet_as', four_octet_as), ('extended_message', extended_message)):
            if value is not None and not isinstance(value, bool):
                raise ProtocolError(f'BGP: invalid {name}: {value!r}')
        families = set()  # type: set[tuple[int, int]]
        for family in add_path:
            if (not isinstance(family, tuple) or len(family) != 2
                    or any(isinstance(code, bool) or not isinstance(code, int) for code in family)
                    or not 0 <= family[0] <= 0xFFFF or not 0 <= family[1] <= 0xFF):
                raise ProtocolError(f'BGP: invalid add_path family: {family!r}')
            families.add((int(family[0]), int(family[1])))
        self.__version__ = None if version is None else int(version)
        self.__four_octet_as__ = four_octet_as
        self.__extended_message__ = extended_message
        self.__add_path__ = frozenset(families)

    def __repr__(self) -> 'str':
        """Representation of the context, naming its state."""
        return (f'{type(self).__name__}(version={self.__version__!r}, four_octet_as={self.__four_octet_as__!r}, '
                f'extended_message={self.__extended_message__!r}, add_path={sorted(self.__add_path__)!r})')


class BGP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in the BGP family.

    - Border Gateway Protocol, BGP-2
      (:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`) [:rfc:`1163`]
    - Border Gateway Protocol 3
      (:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`) [:rfc:`1267`]
    - Border Gateway Protocol 4
      (:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`) [:rfc:`4271`]

    It is abstract, and takes the shape :ref:`protocol-family-dispatch` gives:
    ``version`` names the member; without it, octets give the one
    :meth:`_version_of` finds, and fields are refused (:issue:`2574`).
    :meth:`from_data` reads the class of its data model. See :meth:`__new__`. It
    holds what the members share, the refusals of a header and of an OPEN of
    another version, the readers and builders BGP-2 and BGP-3 share, whose
    messages differ in the OPEN alone, and the checks of their OPEN.

    Note:
        The subpackage does not track the dispatch tier. BGP is dispatched from
        :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
        at port 179, since TCP is what carries it.

    """

    #: ``version``, which names the member and which :meth:`make` does not take, as
    #: a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def alias(self) -> 'str':
        """Acronym of current protocol, the first name of its :meth:`id`."""
        return self.id()[0]

    #: NOTE: On the base, as MQTT's is, so a consumer finds ``bgp`` whichever
    #: member read the message.
    @property
    def info_name(self) -> 'Literal["bgp"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'bgp'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["BGP"], Literal["BGP-3"], Literal["BGP-4"]]':
        """Index ID of the protocol.

        Each member's name as its RFC gives it: :rfc:`1163` names BGP-2 ``BGP``,
        the family's name, and :rfc:`1267` and :rfc:`4271` name ``BGP-3`` and
        ``BGP-4``.

        Returns:
            Index ID of the protocol, each member's name; each member narrows it
            to its own.

        """
        return ('BGP', 'BGP-3', 'BGP-4')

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
                :obj:`dict` is refused, as no key picks a member.

        """
        if cls is not BGP:
            return super().from_data(data, **kwargs)
        for model, member in _MODELS:
            if isinstance(data, model.klass):
                return cast('Self', member.klass.from_data(data, **kwargs))
        raise ProtocolError('BGP: invalid data: must be a BGPv2, BGPv3 or BGPv4 data model')

    @classmethod
    def index_member(cls) -> 'AppType_TCP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`TCP.bgp <pcapkit.const.reg.apptype.tcp.TCP.bgp>`,
            TCP port 179, which every member inherits and
            :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _TCP.klass.bgp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[2, 3, 4]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[2, 3, 4]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[2, 3, 4]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of BGP, ``2``, ``3`` or ``4``: the member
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
            ProtocolError: If ``version`` names no member, or is not this class's
                own version: that of the member it is or derives from, which a
                subclass outside the members does not have.

        """
        if file is NO_VALUE:
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._construction_member({'version': version})
        # NOTE: ``_parse``, inline, as the base's ``__init__`` takes no ``version``, and
        # calling ``_parse`` adds a frame per layer (#1610, #2840).
        keywords = self._start_parse(file, layer, protocol, context, {}, fields)
        self.__post_init__(file, length, **keywords)
        self._info.__update__(packet=self.packet.payload)

    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'BGP':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member. Without it, octets give the
        member :meth:`_version_of` finds, and fields are refused. That member's
        ``__init__`` then runs with the same arguments. A subclass of this class
        is created as itself.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if ``version`` names no member, or if
                fields come without it.

        """
        if cls is not BGP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(BGP)
        version = kwargs.get('version')
        if version is None:
            size = BGP_HEADER_LENGTH + 1 if length is None else min(length, BGP_HEADER_LENGTH + 1)
            if isinstance(file, bytes):
                head = file[:size]
            else:
                offset = file.tell()
                head = file.read(size)
                file.seek(offset)
            version = cls._version_of(head, kwargs.get('context'))
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the header's."""
        return BGP_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_BGPv2 | Data_BGPv3 | Data_BGPv4') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'marker': data.marker,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.length,
            'type': data.type,
            'message': data.message,
            'payload': cls._make_payload(data),
        }

    def _make_classful_empty(self, data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make a BGP-2 or BGP-3 message of no fields past the header, as a KEEPALIVE is.

        Args:
            data: Message fields, of which there are none.

        Returns:
            No octets.

        """
        return b''

    @staticmethod
    def _mimic(*, wireshark: 'Verdict', scapy: 'Verdict' = 'accept') -> 'Verdict':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Args:
            wireshark: What ``dissect_bgp`` in :file:`epan/dissectors/packet-bgp.c`
                does with it, as the reader works out.
            scapy: What Scapy 2.8.0's ``BGP`` layers in :file:`scapy/contrib/bgp.py`
                do with it, which flag nothing: they read a value silently, or fail
                on it, as
                :func:`~pcapkit.protocols.application.bgpv4.protocol._scapy_capability`
                and :func:`~pcapkit.protocols.application.bgpv4.protocol._scapy_attribute`
                work out.

        Returns:
            ``wireshark`` under ``'wireshark'``; ``scapy`` under ``'scapy'``;
            :obj:`None` under ``'dpkt'``, whose ``TCP`` dispatches no port to its
            ``BGP``, and unset.

        """
        if config.MIMIC == 'wireshark':
            return wireshark
        if config.MIMIC == 'scapy':
            return scapy
        return None

    def _check_bgp_header(self, schema: 'Schema_BGPv2 | Schema_BGPv3 | Schema_BGPv4', length: 'int',
                          minimum: 'dict[int, int]') -> 'Optional[int]':
        """Refuse a message header that lays out no message.

        A cut in the header, a segment shorter than it, and a Length below 19 or
        short of the fixed fields of its Type leave no layout to read the message
        by, and a Length past the octets on the wire no end; parsed on its own, the
        wire ends with the data (:issue:`3835`). A cut in a message the wire holds
        is the short read's (:issue:`3842`).

        Args:
            schema: The header, as parsed.
            length: Octets from the header on.
            minimum: Octets of the fixed fields past the header of each Type that
                has them, in the member's version.

        Returns:
            The octets past the header a capture cut the message to, inside a
            frame whose lengths hold it, past which ``schema.message`` is zeros;
            :obj:`None` for a whole message.

        Raises:
            ProtocolError: If the octets end inside the header, or the Length is
                below 19, past the octets on the wire, or short of the fixed
                fields of its Type, whether the capture cut the message or not.

        """
        cut = schema.__dict__.get('__short_read__')
        if (cut is not None and cut[0] != 'message') or length < BGP_HEADER_LENGTH:
            raise ProtocolError(f'{self.alias}: invalid format: {min(length, len(self))} octet(s) for the header')
        if schema.length < BGP_HEADER_LENGTH:
            raise ProtocolError(f'{self.alias}: invalid length: {schema.length}')
        if schema.length > length:
            raise ProtocolError(f'{self.alias}: length {schema.length} past the {length} octet(s) on the wire')
        if len(schema.message) < minimum.get(int(schema.type), 0):
            raise ProtocolError(f'{self.alias}: [Type {int(schema.type)}] invalid length: {schema.length}')
        return None if cut is None else cut[1]

    def _check_bgp_version(self, type_: 'int', octets: 'bytes', version: 'int') -> 'None':
        """Refuse an OPEN of a version other than the member's own.

        Args:
            type_: Type.
            octets: The octets past the header the capture holds.
            version: The member's own version.

        Raises:
            ProtocolError: If ``type_`` is an OPEN's and ``octets`` hold a Version
                other than ``version``, whether the capture cut the message or
                not, as a version naming another layout is structural
                (:issue:`3234`).

        """
        if type_ == Enum_MessageType.OPEN and octets and octets[0] != version:
            raise ProtocolError(f'{self.alias}: [Type 1] unsupported version: {octets[0]}')

    @classmethod
    def _version_of(cls, head: 'bytes', context: 'Any') -> 'int':
        """The version of the message ``head`` opens.

        Args:
            head: The message up to the octet past its header, an OPEN's Version.
            context: The ``context`` of the parse, searched for a
                :class:`BGPContext` where the message carries no version.

        Returns:
            The Version of an OPEN; else the ``version`` of the
            :class:`BGPContext`; else ``4``, so that a BGP-4 capture holding no
            OPEN is read; which :meth:`_member_of_version` then checks.

        """
        if len(head) > BGP_HEADER_LENGTH and head[BGP_HEADER_LENGTH - 1] == Enum_MessageType.OPEN:
            return head[BGP_HEADER_LENGTH]
        found = ContextRegistry.make(context).match(cls.id(), BGPContext)
        if found is not None and found.version is not None:
            return found.version
        return 4

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[BGP]':
        """The member that reads a ``version`` of BGP.

        Args:
            version: Version of BGP.

        Returns:
            :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`,
            :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` and
            :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` for ``2``,
            ``3`` and ``4``.

        Raises:
            ProtocolError: For any other ``version``, or one that is no :obj:`int`, as
                a :obj:`bool` or a :obj:`float` is even where it equals one.

        """
        if isinstance(version, int) and not isinstance(version, bool):
            for number, member in _MEMBERS:
                if version == number:
                    return member.klass
        raise ProtocolError(f'BGP: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the member ``version`` names; on another, the class itself,
        of which ``version`` must name the member it is or derives from.
        ``version`` is taken out of ``fields``, as the member's :meth:`make` does
        not read it.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing; if it names
                no member; or if it is not the class's own version, which a
                subclass outside the members does not have.

        """
        version = fields.pop('version', None)
        klass = cls  # type: Type[BGP]
        if cls is BGP:
            if version is None:
                versions = ' or '.join(f'version={number}' for number, _ in _MEMBERS)
                raise ProtocolError(f'BGP: no version to build with; pass {versions}')
            klass = cls._member_of_version(version)
        if version is not None and not issubclass(klass, cls._member_of_version(version)):
            inside = issubclass(klass, tuple(member.klass for _, member in _MEMBERS))
            raise ProtocolError(f'{klass.__name__}: version={version!r} names another member' if inside
                                else f'{klass.__name__}: no version of its own to match version={version!r}')
        return cast('Type[Self]', klass)

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor: a further whole message, or the rest undissected.

        A TCP segment may carry several messages (:issue:`2536`). So the ``-1``
        remainder is dissected as this class when a whole message opens it, its
        Length ending inside it (:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`,
        :rfc:`4271#section-4.1`), and is otherwise kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
        :meth:`Application._import_next_layer
        <pcapkit.protocols.application.application.Application._import_next_layer>`
        keeps it. A message the segment ends inside is the reassembly limit, and
        stays raw. The Marker and the Type are left to the member's ``read()``, so
        a whole message it refuses is kept with its error.

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the segment) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further message, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        """
        rest = self._get_payload()[:length]
        if (proto == -1 and not self._sigterm and len(rest) >= BGP_HEADER_LENGTH
                and int.from_bytes(rest[BGP_HEADER_LENGTH - 3:BGP_HEADER_LENGTH - 1], 'big') <= len(rest)):
            return self._import_next_message(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super()._import_next_layer(proto, length, packet=packet)

    @beholder  # type: ignore[arg-type]
    def _import_next_message(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                             packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import the further message :meth:`_import_next_layer` found.

        Arguments:
            proto: next layer protocol index, the ``-1`` sentinel
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class, read as following another, or of
            :class:`~pcapkit.protocols.misc.raw.protocol.Raw` carrying the
            parser's ``error`` when :func:`~pcapkit.corekit.decorators.beholder`
            replaces a message that fails to parse.

        """
        file_ = self._get_payload()
        return self._parse_next_layer(type(self), file_, len(file_) if length is None else length,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx, chained=True)

    def _check_classful_header(self, schema: 'Schema_BGPv2 | Schema_BGPv3', length: 'int',
                               minimum: 'dict[int, int]', version: 'int', *, chained: 'bool') -> 'Optional[int]':
        """Refuse a BGP-2 or BGP-3 header that lays out no message, and check its Marker, Type and Length.

        Args:
            schema: The header, as parsed.
            length: Octets from the header on.
            minimum: Octets of the fixed fields past the header of each Type that
                has them, in the member's version.
            version: The member's own version.
            chained: Whether the message follows another in its segment.

        Returns:
            As :meth:`_check_bgp_header` returns, so that the octets past the
            header of a cut message are kept as read, zeros past the cut, as
            :meth:`BGPv4.read <pcapkit.protocols.application.bgpv4.protocol.BGPv4.read>`
            keeps them (:issue:`3842`).

        Raises:
            ProtocolError: As :meth:`_check_bgp_header` and :meth:`_check_bgp_version`
                refuse; on a construction, as the warnings below are; under
                :envvar:`PCAPKIT_MIMIC`, as :ref:`mimic-mode-bgp` has it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for the Marker of an OPEN not
                all ones (:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`), a Type
                other than 1 to 4, a Length over 4096, and that of a KEEPALIVE other
                than 19 (:rfc:`1163#section-6.1`, :rfc:`1267#section-6.1`), whether
                the capture cut the message or not; under :envvar:`PCAPKIT_MIMIC`,
                as :ref:`mimic-mode-bgp` has it.

        """
        cut = self._check_bgp_header(schema, length, minimum)
        type_ = schema.type
        if schema.marker != BGP_MARKER:
            # NOTE: Wireshark finds no message there, and flags one after another; Scapy finds none. The
            # RFC requires all ones of an OPEN alone, as the authentication it names may compute another's.
            mimic = self._mimic(wireshark=None if chained else 'refuse', scapy='refuse')
            if type_ == Enum_MessageType.OPEN:
                nonconforming(f'{self.alias}: [Type 1] invalid marker: {schema.marker.hex()}', mimic=mimic)
            elif mimic is not None:
                anomalous(f'{self.alias}: invalid marker: {schema.marker.hex()}', mimic=mimic)
        if type_.name == 'Unassigned':
            nonconforming(f'{self.alias}: invalid message type: {int(type_)}', mimic=self._mimic(wireshark='accept'))
        if schema.length > BGP_MAX_LENGTH or (type_ == Enum_MessageType.KEEPALIVE
                                              and schema.length != BGP_HEADER_LENGTH):
            # NOTE: Wireshark flags the Length of a KEEPALIVE, an OPEN and a Type 6 message alone.
            flagged = type_ in (Enum_MessageType.OPEN, Enum_MessageType.KEEPALIVE, 6)
            nonconforming(f'{self.alias}: [Type {int(type_)}] invalid length: {schema.length}',
                          mimic=self._mimic(wireshark=None if flagged else 'accept'))
        self._check_bgp_version(type_, schema.message if cut is None else schema.message[:cut], version)
        return cut

    def _read_classful_message(self, type_: 'Enum_MessageType', data: 'bytes',
                               errors: 'Type[IntEnum]') -> 'Data_Notification | bytes':
        """Read a BGP-2 or BGP-3 message other than an OPEN by its Type.

        Args:
            type_: Type.
            data: The octets past the header.
            errors: The member's OPEN Message Error subcodes.

        Returns:
            Parsed NOTIFICATION; the raw octets of another Type.

        """
        if type_ == Enum_MessageType.NOTIFICATION:
            return self._read_classful_notification(data, errors)
        return data

    def _make_classful_message(self, type_: 'Enum_MessageType', message: 'Any',
                               opener: 'Callable[[Any], bytes]') -> 'bytes':
        """Make the message past a BGP-2 or BGP-3 header by its Type.

        Args:
            type_: Type.
            message: Raw octets, or the data model of an OPEN or a NOTIFICATION
                or a mapping of its fields, of which another Type has none;
                :obj:`None` for its default.
            opener: The member's builder of an OPEN.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If ``message`` is none of those.
            UnexpectedKeyword: If ``message`` holds a key its builder never
                reads (:issue:`3572`).

        """
        if message is None:
            message = {}
        if isinstance(message, (bytes, bytearray)):
            return bytes(message)
        name = f'[Type {int(type_)}]'
        if not isinstance(message, Mapping):
            raise ProtocolError(f'{self.alias}: {name} invalid message: {message!r}')
        builder = {
            Enum_MessageType.OPEN: opener,
            Enum_MessageType.NOTIFICATION: self._make_classful_notification,
        }.get(type_, self._make_classful_empty)  # type: Callable[[Any], bytes]
        with self._read_fields(message, builder, name=name) as fields:
            octets = builder(fields)
        return octets

    def _make_classful_length(self, total_length: 'Optional[int]', body: 'bytes') -> 'int':
        """Make the Length of a BGP-2 or BGP-3 message.

        Args:
            total_length: Length given; :obj:`None` for the message's.
            body: The octets past the header.

        Returns:
            Length.

        Raises:
            ProtocolError: If ``total_length`` does not fit, or is not the length
                of the message.

        """
        size = BGP_HEADER_LENGTH + len(body)
        length = self._make_uint(size if total_length is None else total_length, bits=16, name='length')
        if length != size:
            raise ProtocolError(f'{self.alias}: length {length} is not the {size} octet(s) of the message')
        return length

    def _check_classful_open(self, code: 'int', data: 'bytes') -> 'None':
        """Check the authentication of a BGP-2 or BGP-3 OPEN.

        Args:
            code: Authentication Code.
            data: Authentication Data.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for Authentication Data
                after an Authentication Code of zero (:rfc:`1163#section-6.2`);
                and on a construction too, for a non-zero Authentication Code,
                whose mechanism lies outside the RFC (:rfc:`1163#section-4.2`).

        """
        if code:
            anomalous(f'{self.alias}: [Type 1] unsupported Authentication Code: {code}')
        elif data:
            nonconforming(f'{self.alias}: [Type 1] {len(data)} octet(s) of Authentication Data, with no '
                          'Authentication Code')

    def _read_classful_notification(self, data: 'bytes', errors: 'Type[IntEnum]') -> 'Data_Notification':
        """Read a BGP-2 or BGP-3 NOTIFICATION message (:rfc:`1163#section-4.5`).

        Args:
            data: The octets past the header.
            errors: The member's OPEN Message Error subcodes.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If it ends inside its Error code and Error subcode.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an Error code other
                than 1 to 6, and an Error subcode its code does not define, an
                error the receiver logs (:rfc:`1163#section-6.4`).

        """
        number = self._read_uint(data, size=1, what='[Type 3] Error code')
        value = self._read_uint(data, 1, size=1, what='[Type 3] Error subcode')
        code = Enum_ErrorCode.get(number)
        tables = {
            Enum_ErrorCode.Message_Header_Error: Enum_MessageHeaderError,
            Enum_ErrorCode.OPEN_Message_Error: errors,
            Enum_ErrorCode.UPDATE_Message_Error: Enum_UpdateMessageError,
        }  # type: dict[int, Type[IntEnum]]
        table = tables.get(code)
        subcode = value if table is None else table.get(value)  # type: int
        if code.name == 'Unassigned':
            nonconforming(f'{self.alias}: [Type 3] invalid error code: {number}')
        elif value if table is None else subcode.name == 'Unassigned':  # type: ignore[attr-defined]
            nonconforming(f'{self.alias}: [Type 3] invalid error subcode: {value}')
        return Data_Notification(code=code, subcode=subcode, data=data[2:])

    def _make_classful_notification(self, data: 'Data_Notification | Mapping[str, Any]') -> 'bytes':
        """Make a BGP-2 or BGP-3 NOTIFICATION message.

        Args:
            data: Message fields, i.e. ``code``, Cease by default, ``subcode``
                and ``data``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit.

        """
        code = self._make_index(data.get('code', Enum_ErrorCode.Cease), Enum_ErrorCode, bits=8,
                                name='[Type 3] error code')
        subcode = self._make_uint(data.get('subcode', 0), bits=8, name='[Type 3] error subcode')
        return bytes((int(code), subcode)) + self._make_classful_octets(data.get('data', b''), '[Type 3] data')

    def _check_classful_address(self, address: 'ipaddress.IPv4Address', name: 'str') -> 'None':
        """Check a host address by the class of the address.

        It is of class A, B or C (:rfc:`791#section-3.2`), of a network number
        neither 0 nor 127 (:rfc:`1122#section-3.2.1.3`), and of a host number
        neither zero nor all ones, as no mask is given.

        Args:
            address: The address.
            name: The field, as messages name it.

        Raises:
            ProtocolError: On a construction, for one that is not; under
                :envvar:`PCAPKIT_MIMIC`, as :ref:`mimic-mode-bgp` has it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for one that is not; under
                :envvar:`PCAPKIT_MIMIC`, as :ref:`mimic-mode-bgp` has it.

        """
        first = address.packed[0]
        for mask, value, bits in BGP_CLASSES:
            if first & mask == value:
                host, ones = int(address) & 0xFFFFFFFF >> bits, 0xFFFFFFFF >> bits
                if first not in BGP_CLASSFUL_RESERVED and 0 < host < ones:
                    return
                break
        # NOTE: Wireshark and Scapy read a BGP-3 Identifier where BGP-4 lays its own out, and check none.
        nonconforming(f'{self.alias}: {name} is no host address: {address}', mimic=self._mimic(wireshark='accept'))

    def _make_classful_octets(self, value: 'Any', name: 'str') -> 'bytes':
        """Make a BGP-2 or BGP-3 field of undistinguished octets.

        Args:
            value: The octets.
            name: The field, as messages name it.

        Returns:
            ``value``.

        Raises:
            ProtocolError: If ``value`` is not :class:`bytes`.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {name} invalid: {value!r}')
        return bytes(value)
