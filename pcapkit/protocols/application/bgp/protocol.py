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
   * - 1
     - :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`
     - :rfc:`1105`
   * - 2
     - :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`
     - :rfc:`1163`
   * - 3
     - :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`
     - :rfc:`1267`
   * - 4
     - :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`
     - :rfc:`4271`

TCP port 179 binds this base, which picks the member. A BGP-1 message carries
its Version in its header (:rfc:`1105#section-3.1`), so one whose two-octet Marker
is all ones, Length 8 to 1024, Version 1 and Type 1 to 5 gives
:class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`, unless the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names a later
version, whose Marker need be all ones only in an OPEN or with no authentication
(:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`). From BGP-2 on, a message carries
its Version in an OPEN alone (:rfc:`1163#section-4.2`, :rfc:`1267#section-4.2`,
:rfc:`4271#section-4.2`), so an OPEN gives the member of its Version, and another
message the one the
:class:`~pcapkit.protocols.application.bgp.protocol.BGPContext` names, else
:class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4`.

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol

.. versionadded:: 1.13.0

"""
import ipaddress
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.bgp.message_header_error import MessageHeaderError as Enum_MessageHeaderError
from pcapkit.const.bgp.origin import Origin as Enum_Origin
from pcapkit.const.bgpv1.message_type import MessageType as Enum_BGPv1MessageType
from pcapkit.const.bgpv2.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgpv2.path_attribute import PathAttribute as Enum_PathAttribute
from pcapkit.const.bgpv2.update_message_error import UpdateMessageError as Enum_UpdateMessageError
from pcapkit.corekit.context import ContextRegistry, ProtocolContext
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.bgp.const import (BGP_CLASSES, BGP_CLASSFUL_FIXED,
                                                     BGP_CLASSFUL_MANDATORY, BGP_CLASSFUL_RESERVED,
                                                     BGP_CLASSFUL_UPDATE_MINIMUM,
                                                     BGP_CLASSFUL_WELL_KNOWN,
                                                     BGP_FLAG_EXTENDED_LENGTH, BGP_FLAG_OPTIONAL,
                                                     BGP_FLAG_PARTIAL, BGP_FLAG_TRANSITIVE,
                                                     BGP_FLAG_UNUSED, BGP_HEADER_LENGTH, BGP_MARKER,
                                                     BGP_MAX_LENGTH, BGPV1_HEADER_LENGTH,
                                                     BGPV1_MARKER, BGPV1_MAX_LENGTH, BGPV4_MINIMUM)
from pcapkit.protocols.application.bgp.data import Address as Data_Address
from pcapkit.protocols.application.bgp.data import ASPath as Data_ASPath
from pcapkit.protocols.application.bgp.data import AttributeValue as Data_AttributeValue
from pcapkit.protocols.application.bgp.data import Integer as Data_Integer
from pcapkit.protocols.application.bgp.data import Notification as Data_Notification
from pcapkit.protocols.application.bgp.data import Origin as Data_Origin
from pcapkit.protocols.application.bgp.data import PathAttribute as Data_PathAttribute
from pcapkit.protocols.application.bgp.data import Update as Data_Update
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse, _read_ahead
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Callable, Optional, Type, Union

    from aenum import IntEnum
    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.application.bgpv1.schema import BGPv1 as Schema_BGPv1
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
    (1, ModuleDescriptor('pcapkit.protocols.application.bgpv1.protocol', 'BGPv1')),
    (2, ModuleDescriptor('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2')),
    (3, ModuleDescriptor('pcapkit.protocols.application.bgpv3.protocol', 'BGPv3')),
    (4, ModuleDescriptor('pcapkit.protocols.application.bgpv4.protocol', 'BGPv4')),
)

#: Each member's data model and the member, by which :meth:`BGP.from_data` picks
#: it, as no data model carries the version.
_MODELS: 'tuple[tuple[ModuleDescriptor[Any], ModuleDescriptor[BGP]], ...]' = (
    (ModuleDescriptor('pcapkit.protocols.application.bgpv1.data', 'BGPv1'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv1.protocol', 'BGPv1')),
    (ModuleDescriptor('pcapkit.protocols.application.bgpv2.data', 'BGPv2'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv2.protocol', 'BGPv2')),
    (ModuleDescriptor('pcapkit.protocols.application.bgpv3.data', 'BGPv3'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv3.protocol', 'BGPv3')),
    (ModuleDescriptor('pcapkit.protocols.application.bgpv4.data', 'BGPv4'),
     ModuleDescriptor('pcapkit.protocols.application.bgpv4.protocol', 'BGPv4')),
)


class BGPContext(ProtocolContext):
    """The session state BGP messages are read under, which their octets do not carry.

    A session's version is in its OPEN messages alone from BGP-2 on (:class:`BGP`), and the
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

    - Border Gateway Protocol, BGP-1
      (:class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`) [:rfc:`1105`]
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

        Each member's name as its RFC gives it: :rfc:`1105` and :rfc:`1163` name
        BGP-1 and BGP-2 ``BGP``, the family's name, and :rfc:`1267` and
        :rfc:`4271` name ``BGP-3`` and ``BGP-4``.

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
        raise ProtocolError('BGP: invalid data: must be a BGPv1, BGPv2, BGPv3 or BGPv4 data model')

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
                     version: 'Optional[Literal[1, 2, 3, 4]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[1, 2, 3, 4]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[1, 2, 3, 4]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of BGP, ``1``, ``2``, ``3`` or ``4``: the member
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

    @_read_ahead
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
                fields come without it, or octets within ``length`` are empty,
                whatever the :class:`BGPContext` names (:issue:`3948`).

        """
        if cls is not BGP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        # NOTE: ``_read_ahead`` hands on ``bytes`` as a stream holding them (#4076).
        file = cast('Optional[IO[bytes]]', file)
        if file is None:
            raise _nothing_to_parse(BGP)
        version = kwargs.get('version')
        if version is None:
            size = BGP_HEADER_LENGTH + 1 if length is None else min(length, BGP_HEADER_LENGTH + 1)
            offset = file.tell()
            head = file.read(size)
            file.seek(offset)
            if not head:
                # NOTE: As the shared VersionedBase refuses it, the context aside, since no
                # message of any version is empty (#3948).
                raise ProtocolError('BGP: an empty packet names no member')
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
            'total_length': data.get('length'),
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

    def _check_bgp_header(self, schema: 'Schema_BGPv1 | Schema_BGPv2 | Schema_BGPv3 | Schema_BGPv4', length: 'int',
                          minimum: 'dict[int, int]', *, header: 'int' = BGP_HEADER_LENGTH) -> 'Optional[int]':
        """Refuse a message header that lays out no message.

        A cut in the header, a segment shorter than it, and a Length below the
        header's or short of the fixed fields of its Type leave no layout to read the message
        by, and a Length past the octets on the wire no end; parsed on its own, the
        wire ends with the data (:issue:`3835`). A cut in a message the wire holds
        is the short read's (:issue:`3842`).

        Args:
            schema: The header, as parsed.
            length: Octets from the header on.
            minimum: Octets of the fixed fields past the header of each Type that
                has them, in the member's version.
            header: Octets of the member's header, BGP-1's 8 or the 19 of later
                versions.

        Returns:
            The octets past the header a capture cut the message to, inside a
            frame whose lengths hold it, past which ``schema.message`` is zeros;
            :obj:`None` for a whole message.

        Raises:
            ProtocolError: If the octets end inside the header, or the Length is
                below the header's, past the octets on the wire, or short of the fixed
                fields of its Type, whether the capture cut the message or not.

        """
        cut = cut_at(schema)
        if (cut is not None and cut.field != 'message') or length < header:
            raise ProtocolError(f'{self.alias}: invalid format: {min(length, len(self))} octet(s) for the header')
        if schema.length < header:
            raise ProtocolError(f'{self.alias}: invalid length: {schema.length}')
        if schema.length > length:
            raise ProtocolError(f'{self.alias}: length {schema.length} past the {length} octet(s) on the wire')
        if len(schema.message) < minimum.get(int(schema.type), 0):
            raise ProtocolError(f'{self.alias}: [Type {int(schema.type)}] invalid length: {schema.length}')
        return None if cut is None else cut.count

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
            ``1`` for a BGP-1 header, its two-octet Marker all ones, a Length of 8
            to 1024, the Version 1 and a Type of 1 to 5 (:rfc:`1105#section-3.1`),
            unless the :class:`BGPContext` names a later version, whose Marker need
            be all ones only in an OPEN or with no authentication
            (:rfc:`1163#section-4.1`, :rfc:`1267#section-4.1`), so may open so by
            chance; else the Version of an OPEN; else the ``version`` of the
            :class:`BGPContext`; else ``4``, so that a BGP-4 capture holding no
            OPEN is read; which :meth:`_member_of_version` then checks.

        Raises:
            ProtocolError: If an OPEN's Version is 1, as BGP-1 carries its Version
                in its header alone (:rfc:`1105#section-3.1`).

        """
        found = ContextRegistry.make(context).match(cls.id(), BGPContext)
        named = None if found is None else found.version
        if (named in (None, 1) and head[:2] == BGPV1_MARKER and head[4:5] == b'\x01' and len(head) > 5
                and BGPV1_HEADER_LENGTH <= int.from_bytes(head[2:4], 'big') <= BGPV1_MAX_LENGTH
                and Enum_BGPv1MessageType.get(head[5]).name != 'Unassigned'):
            return 1
        if len(head) > BGP_HEADER_LENGTH and head[BGP_HEADER_LENGTH - 1] == Enum_MessageType.OPEN:
            if head[BGP_HEADER_LENGTH] == 1:
                raise ProtocolError('BGP: invalid version: 1')
            return head[BGP_HEADER_LENGTH]
        return 4 if named is None else named

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[BGP]':
        """The member that reads a ``version`` of BGP.

        Args:
            version: Version of BGP.

        Returns:
            :class:`~pcapkit.protocols.application.bgpv1.protocol.BGPv1`,
            :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`,
            :class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` and
            :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` for ``1``,
            ``2``, ``3`` and ``4``.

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
                other than 1 to 4, a Length over 4096, that of a KEEPALIVE other than
                19, and that of an UPDATE below 37 (:rfc:`1163#section-6.1`,
                :rfc:`1267#section-6.1`), whether the capture cut the message or not;
                under :envvar:`PCAPKIT_MIMIC`, as :ref:`mimic-mode-bgp` has it.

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
            # NOTE: Wireshark reads Types 5, 6 and 128, and Scapy Type 5, as BGP-4 lays them out.
            nonconforming(f'{self.alias}: invalid message type: {int(type_)}',
                          mimic=self._mimic_classful_message(int(type_), schema.length,
                                                             schema.message if cut is None else schema.message[:cut]))
        if (schema.length > BGP_MAX_LENGTH
                or (type_ == Enum_MessageType.KEEPALIVE and schema.length != BGP_HEADER_LENGTH)
                or (type_ == Enum_MessageType.UPDATE and schema.length < BGP_CLASSFUL_UPDATE_MINIMUM)):
            # NOTE: Wireshark flags the Length of a KEEPALIVE, an OPEN and a Type 6 message alone.
            flagged = type_ in (Enum_MessageType.OPEN, Enum_MessageType.KEEPALIVE, 6)
            nonconforming(f'{self.alias}: [Type {int(type_)}] invalid length: {schema.length}',
                          mimic=self._mimic(wireshark=None if flagged else 'accept'))
        self._check_bgp_version(type_, schema.message if cut is None else schema.message[:cut], version)
        if (cut is None and schema.marker == BGP_MARKER and int(type_) in minimum
                and len(schema.message) < BGPV4_MINIMUM[int(type_)]):
            # NOTE: Wireshark and Scapy read a message of each of those Types by BGP-4's layout, and
            # throw past its end, as on a BGP-2 OPEN below 29 octets and an UPDATE below 23. A cut
            # message is kept as read (#3842), and Wireshark reads none after a Marker not all ones.
            mimic = self._mimic(wireshark='refuse', scapy='refuse')
            if mimic is not None:
                anomalous(f'{self.alias}: [Type {int(type_)}] invalid length: {schema.length}', mimic=mimic)
        return cut

    def _mimic_classful_message(self, type_: 'int', length: 'int', data: 'bytes') -> 'Verdict':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message of a Type BGP-2
        and BGP-3 do not assign, which it reads as BGP-4's (:issue:`3296`).

        Args:
            type_: Type.
            length: Length.
            data: The octets past the header the capture holds.

        Returns:
            As BGP-4 works it out: under ``'wireshark'``, as
            :meth:`BGPv4._mimic_bgp_message <pcapkit.protocols.application.bgpv4.protocol.BGPv4._mimic_bgp_message>`
            does; under ``'scapy'``, as
            :meth:`BGPv4._scapy_bgp_message <pcapkit.protocols.application.bgpv4.protocol.BGPv4._scapy_bgp_message>`
            does; :obj:`None` under ``'dpkt'`` and unset.

        """
        # NOTE: Imported here, as the member imports this module.
        from pcapkit.protocols.application.bgpv4.protocol import \
            BGPv4  # pylint: disable=import-outside-toplevel

        if config.MIMIC not in ('wireshark', 'scapy'):
            return None
        # NOTE: Uninitialised, as BGP.__new__ returns a member, since neither verdict reads its state.
        reader = cast(BGPv4, BGPv4.__new__(BGPv4))
        if config.MIMIC == 'wireshark':
            return reader._mimic_bgp_message(type_, length, data)  # pylint: disable=protected-access
        return reader._scapy_bgp_message(type_, data)  # pylint: disable=protected-access

    def _read_classful_message(self, type_: 'Enum_MessageType', data: 'bytes',
                               errors: 'Type[IntEnum]') -> 'Data_Update | Data_Notification | bytes':
        """Read a BGP-2 or BGP-3 message other than an OPEN by its Type.

        Args:
            type_: Type.
            data: The octets past the header.
            errors: The member's OPEN Message Error subcodes.

        Returns:
            Parsed UPDATE or NOTIFICATION; the raw octets of another Type.

        """
        if type_ == Enum_MessageType.UPDATE:
            return self._read_classful_update(data)
        if type_ == Enum_MessageType.NOTIFICATION:
            return self._read_classful_notification(data, errors)
        return data

    def _make_classful_message(self, type_: 'Enum_MessageType', message: 'Any',
                               opener: 'Callable[[Any], bytes]') -> 'bytes':
        """Make the message past a BGP-2 or BGP-3 header by its Type.

        Args:
            type_: Type.
            message: Raw octets, or the message's data model or a mapping of its
                fields; :obj:`None` for its default.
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
            Enum_MessageType.UPDATE: self._make_classful_update,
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

    def _read_classful_update(self, data: 'bytes') -> 'Data_Update':
        """Read a BGP-2 or BGP-3 UPDATE message (:rfc:`1163#section-4.3`).

        Args:
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If its path attributes, or one of them, run past what
                holds them.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the members list.

        """
        total = self._read_uint(data, size=2, what='[Type 2] Total Path Attributes Length')
        attributes = self._read_classful_attributes(self._read_octets(data, 2, size=total,
                                                                      what='[Type 2] path attributes'))

        rest = data[2 + total:]
        if len(rest) % 4:
            # NOTE: The Length leaves no whole number of networks (RFC 1163, section 6.3).
            nonconforming(f'{self.alias}: [Type 2] {len(rest)} octet(s) of networks, not four each')
            return Data_Update(total_path_attribute_length=total, path_attributes=attributes, networks=rest)
        networks = tuple(ipaddress.IPv4Address(rest[offset:offset + 4]) for offset in range(0, len(rest), 4))
        for network in networks:
            self._check_classful_address(network, '[Type 2] network', network=True)
        return Data_Update(total_path_attribute_length=total, path_attributes=attributes, networks=networks)

    def _make_classful_update(self, data: 'Data_Update | Mapping[str, Any]') -> 'bytes':
        """Make a BGP-2 or BGP-3 UPDATE message.

        Args:
            data: Message fields, i.e. ``path_attributes``, ``networks``, as IPv4
                addresses or raw octets, and optionally
                ``total_path_attribute_length``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit, or
                ``total_path_attribute_length`` is not the length of the path
                attributes.
            UnexpectedKeyword: If an attribute, or the fields of its value, hold
                a key its builder never reads (:issue:`3572`).

        """
        attributes = self._make_classful_attributes(data.get('path_attributes', ()))
        total = self._make_uint(len(attributes), bits=16, name='[Type 2] total path attribute length')
        if data.get('total_path_attribute_length', total) != total:
            raise ProtocolError(f'{self.alias}: [Type 2] total path attribute length '
                                f'{data["total_path_attribute_length"]!r} is not the {total} octet(s) of the '
                                'path attributes')
        networks = data.get('networks', ())
        if not isinstance(networks, (bytes, bytearray)):
            networks = b''.join(parse_ip_address(network, f'{self.alias}: [Type 2] network', version=4).packed
                                for network in self._classful_items(networks, '[Type 2] networks'))
        return total.to_bytes(2, 'big') + attributes + bytes(networks)

    def _read_classful_attributes(self, data: 'bytes') -> 'tuple[Data_PathAttribute, ...]':
        """Read the path attributes of a BGP-2 or BGP-3 UPDATE message.

        A value of a code no RFC defines, or of a length its Type Code does not
        take, is kept as raw octets.

        Args:
            data: Their octets.

        Returns:
            Parsed attributes.

        Raises:
            ProtocolError: If an attribute runs past ``data``.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :meth:`_check_classful_flags` and :meth:`_check_classful_attributes`
                warn, and for a value of a length its Type Code does not take.

        """
        entries = []  # type: list[tuple[int, Enum_PathAttribute, bytes]]
        offset = 0
        while offset < len(data):
            flags = data[offset]
            code = Enum_PathAttribute.get(self._read_uint(data, offset + 1, size=1,
                                                          what=f'[Type 2] attribute at octet {offset}'))
            head = 4 if flags & BGP_FLAG_EXTENDED_LENGTH else 3
            size = self._read_uint(data, offset + 2, size=head - 2, what=f'[Attribute {int(code)}] Attribute Length')
            entries.append((flags, code, self._read_octets(data, offset + head, size=size,
                                                           what=f'[Attribute {int(code)}] value')))
            offset += head + size

        readers = {
            Enum_PathAttribute.ORIGIN: self._read_classful_origin,
            Enum_PathAttribute.AS_PATH: self._read_classful_as_path,
            Enum_PathAttribute.NEXT_HOP: self._read_classful_next_hop,
            Enum_PathAttribute.INTER_AS_METRIC: self._read_classful_metric,
        }  # type: dict[int, Callable[[str, bytes], Data_AttributeValue]]
        attributes = []  # type: list[Data_PathAttribute]
        for flags, code, octets in entries:
            name = f'[Attribute {int(code)}]'
            self._check_classful_flags(name, code, flags, len(octets))
            fixed = BGP_CLASSFUL_FIXED.get(int(code))
            fits = not len(octets) % 2 if fixed is None else len(octets) == fixed
            if not fits and code.name != 'Unassigned':
                nonconforming(f'{self.alias}: {name} invalid length: {len(octets)}')
            reader = readers.get(code) if fits else None
            value = octets if reader is None else reader(name, octets)  # type: Union[Data_AttributeValue, bytes]
            attributes.append(Data_PathAttribute(
                optional=bool(flags & BGP_FLAG_OPTIONAL),
                transitive=bool(flags & BGP_FLAG_TRANSITIVE),
                partial=bool(flags & BGP_FLAG_PARTIAL),
                extended_length=bool(flags & BGP_FLAG_EXTENDED_LENGTH),
                unused=flags & BGP_FLAG_UNUSED,
                type=code,
                length=len(octets),
                value=value,
            ))
        self._check_classful_attributes(attributes)
        return tuple(attributes)

    def _make_classful_attributes(self, attributes: 'Iterable[Data_PathAttribute | Mapping[str, Any]]') -> 'bytes':
        """Make the path attributes of a BGP-2 or BGP-3 UPDATE message.

        Args:
            attributes: Each attribute's ``type``, ``value`` and optionally
                ``length``, ``optional``, ``transitive``, ``partial``,
                ``extended_length`` and ``unused``, as
                :class:`~pcapkit.protocols.application.bgp.data.PathAttribute`
                holds them. The flags default to the category of the Type Code
                (:rfc:`1163#section-5`), and to an optional transitive attribute
                for another; Extended Length to a value over 255 octets.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If an attribute is malformed, its value does not fit
                its Attribute Length, or its ``length`` is not its own.
            UnexpectedKeyword: If an attribute, or the fields of its value, hold
                a key its builder never reads (:issue:`3572`).

        """
        out = bytearray()
        for attribute in self._classful_items(attributes, '[Type 2] path attributes', entries=True):
            if 'type' not in attribute:
                raise ProtocolError(f'{self.alias}: [Type 2] invalid path attribute: {attribute!r}')
            code = self._make_index(attribute['type'], Enum_PathAttribute, bits=8, name='[Type 2] attribute type')
            name = f'[Attribute {int(code)}]'
            with self._read_fields(attribute, self._make_classful_attributes, name=name) as fields:
                value, length = fields.get('value', b''), fields.get('length')
                given = [fields.get(key) for key in ('optional', 'transitive', 'partial', 'extended_length')]
                unused = self._make_uint(fields.get('unused', 0), bits=4, name=f'{name} unused flags')

            builder = {
                Enum_PathAttribute.ORIGIN: self._make_classful_origin,
                Enum_PathAttribute.AS_PATH: self._make_classful_as_path,
                Enum_PathAttribute.NEXT_HOP: self._make_classful_next_hop,
                Enum_PathAttribute.INTER_AS_METRIC: self._make_classful_metric,
            }.get(code)  # type: Optional[Callable[[Any], bytes]]
            if isinstance(value, (bytes, bytearray)):
                body = bytes(value)
            elif builder is None or not isinstance(value, Mapping):
                raise ProtocolError(f'{self.alias}: {name} invalid value: {value!r}')
            else:
                with self._read_fields(value, builder, name=name) as items:
                    body = builder(items)

            defaults = (int(code) not in BGP_CLASSFUL_WELL_KNOWN, code != Enum_PathAttribute.INTER_AS_METRIC, False,
                        len(body) > 0xFF)
            optional, transitive, partial, extended = (
                default if flag is None else bool(self._make_uint(flag, bits=1, name=f'{name} {key} flag'))
                for flag, default, key in zip(given, defaults, ('optional', 'transitive', 'partial', 'extended'))
            )
            octets = 2 if extended else 1
            size = self._make_uint(len(body), bits=octets * 8, name=f'{name} length')
            if length is not None and length != size:
                raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the value is {size} '
                                    'octets')
            flags = ((BGP_FLAG_OPTIONAL if optional else 0) | (BGP_FLAG_TRANSITIVE if transitive else 0)
                     | (BGP_FLAG_PARTIAL if partial else 0) | (BGP_FLAG_EXTENDED_LENGTH if extended else 0) | unused)
            out += bytes((flags, int(code))) + size.to_bytes(octets, 'big') + body
        return bytes(out)

    def _check_classful_flags(self, name: 'str', code: 'Enum_PathAttribute', flags: 'int', size: 'int') -> 'None':
        """Check the Attribute Flags of a BGP-2 or BGP-3 path attribute (:rfc:`1163#section-4.3`).

        Args:
            name: The attribute, as messages name it.
            code: Attribute Type Code.
            flags: Attribute Flags.
            size: Octets of its value.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an unrecognized
                attribute marked well-known (:rfc:`1163#section-6.3`), an
                Optional, Transitive or Partial bit conflicting with the Type
                Code, an unused bit set, and the Extended Length bit set for a
                value of up to 255 octets.

        """
        category = flags & (BGP_FLAG_OPTIONAL | BGP_FLAG_TRANSITIVE | BGP_FLAG_PARTIAL)
        if code.name == 'Unassigned' and not flags & BGP_FLAG_OPTIONAL:
            nonconforming(f'{self.alias}: {name} unrecognized well-known attribute')
        elif (category == BGP_FLAG_OPTIONAL | BGP_FLAG_PARTIAL if code.name == 'Unassigned'
              else category != (BGP_FLAG_TRANSITIVE if int(code) in BGP_CLASSFUL_WELL_KNOWN else BGP_FLAG_OPTIONAL)):
            nonconforming(f'{self.alias}: {name} invalid flags: {flags:#04x}')
        if flags & BGP_FLAG_UNUSED:
            nonconforming(f'{self.alias}: {name} unused flags set: {flags & BGP_FLAG_UNUSED:#x}')
        if flags & BGP_FLAG_EXTENDED_LENGTH and size <= 0xFF:
            nonconforming(f'{self.alias}: {name} Extended Length for {size} octet(s)')

    def _read_classful_origin(self, name: 'str', data: 'bytes') -> 'Data_Origin':
        """Read an ORIGIN attribute.

        Args:
            name: The attribute, as messages name it.
            data: Its value, of one octet.

        Returns:
            Parsed value.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for one other than 0 to 2
                (:rfc:`1163#section-6.3`).

        """
        origin = Enum_Origin.get(data[0])
        if origin.name == 'Unassigned':
            nonconforming(f'{self.alias}: {name} invalid ORIGIN: {data[0]}')
        return Data_Origin(origin=origin)

    def _make_classful_origin(self, data: 'Data_Origin | Mapping[str, Any]') -> 'bytes':
        """Make an ORIGIN attribute.

        Args:
            data: Value fields, i.e. ``origin``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``origin`` is a name, or does not fit.

        """
        return bytes((int(self._make_index(data.get('origin', Enum_Origin.IGP), Enum_Origin, bits=8,
                                           name='[Attribute 1] origin')),))

    def _read_classful_as_path(self, name: 'str', data: 'bytes') -> 'Data_ASPath':
        """Read an AS_PATH attribute, its 2-octet AS numbers (:rfc:`1163#section-5`).

        Args:
            name: The attribute, as messages name it.
            data: Its value.

        Returns:
            Parsed value.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an AS appearing twice,
                an AS routing loop (:rfc:`1163#section-6.3`).

        """
        asns = tuple(int.from_bytes(data[offset:offset + 2], 'big') for offset in range(0, len(data), 2))
        if len(set(asns)) < len(asns):
            nonconforming(f'{self.alias}: {name} AS routing loop: {asns}')
        return Data_ASPath(asns=asns)

    def _make_classful_as_path(self, data: 'Data_ASPath | Mapping[str, Any]') -> 'bytes':
        """Make an AS_PATH attribute.

        Args:
            data: Value fields, i.e. ``asns``.

        Returns:
            Value.

        Raises:
            ProtocolError: If an AS number does not fit.

        """
        return b''.join(self._make_uint(asn, bits=16, name='[Attribute 2] AS number').to_bytes(2, 'big')
                        for asn in self._classful_items(data.get('asns', ()), '[Attribute 2] AS numbers'))

    def _read_classful_next_hop(self, name: 'str', data: 'bytes') -> 'Data_Address':
        """Read a NEXT_HOP attribute.

        Args:
            name: The attribute, as messages name it.
            data: Its value, of four octets.

        Returns:
            Parsed value.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :meth:`_check_classful_address` warns of a host address
                (:rfc:`1163#section-6.3`).

        """
        address = ipaddress.IPv4Address(data)
        self._check_classful_address(address, f'{name} NEXT_HOP', network=False)
        return Data_Address(address=address)

    def _make_classful_next_hop(self, data: 'Data_Address | Mapping[str, Any]') -> 'bytes':
        """Make a NEXT_HOP attribute.

        Args:
            data: Value fields, i.e. ``address``.

        Returns:
            Value.

        Raises:
            FieldValueError: If ``address`` is no IPv4 address.

        """
        return parse_ip_address(data.get('address', 0), f'{self.alias}: [Attribute 3] address', version=4).packed

    def _read_classful_metric(self, name: 'str', data: 'bytes') -> 'Data_Integer':  # pylint: disable=unused-argument
        """Read an INTER-AS METRIC attribute.

        Args:
            name: The attribute, as messages name it.
            data: Its value, of two octets.

        Returns:
            Parsed value.

        """
        return Data_Integer(value=int.from_bytes(data, 'big'))

    def _make_classful_metric(self, data: 'Data_Integer | Mapping[str, Any]') -> 'bytes':
        """Make an INTER-AS METRIC attribute.

        Args:
            data: Value fields, i.e. ``value``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` does not fit.

        """
        return self._make_uint(data.get('value', 0), bits=16, name='[Attribute 5] value').to_bytes(2, 'big')

    def _check_classful_attributes(self, attributes: 'list[Data_PathAttribute]') -> 'None':
        """Check the path attributes of a BGP-2 or BGP-3 UPDATE message as a whole.

        Args:
            attributes: Parsed attributes.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an attribute appearing
                twice, and for a mandatory one missing (:rfc:`1163#section-5`,
                :rfc:`1163#section-6.3`).

        """
        codes = [int(attribute.type) for attribute in attributes]
        for code in sorted({code for code in codes if codes.count(code) > 1}):
            nonconforming(f'{self.alias}: [Type 2] attribute {code} more than once')
        for code in BGP_CLASSFUL_MANDATORY:
            if code not in codes:
                nonconforming(f'{self.alias}: [Type 2] missing well-known attribute {code}')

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

    def _check_classful_address(self, address: 'ipaddress.IPv4Address', name: 'str', *, network: 'bool',
                                mimic: 'Verdict' = None) -> 'None':
        """Check a network number or a host address by the class of the address.

        Either is of class A, B or C (:rfc:`791#section-3.2`), and of a network
        number neither 0 nor 127 (:rfc:`1122#section-3.2.1.3`); a network
        number's host number is zero, and a host address's neither zero nor all
        ones, as no mask is given.

        Args:
            address: The address.
            name: The field, as messages name it.
            network: Whether it is a network number rather than a host address.
            mimic: What the engine mimicked does with one that is not, as
                :meth:`_mimic` gives it; :obj:`None` as unset.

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
                if first not in BGP_CLASSFUL_RESERVED and (not host if network else 0 < host < ones):
                    return
                break
        nonconforming(f'{self.alias}: {name} is no {"network number" if network else "host address"}: {address}',
                      mimic=mimic)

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

    def _classful_items(self, items: 'Any', name: 'str', *, entries: 'bool' = False) -> 'tuple[Any, ...]':
        """Check the items of a BGP-2 or BGP-3 field that holds several.

        Args:
            items: The items given.
            name: The field, as messages name it.
            entries: Whether each item is a mapping of fields.

        Returns:
            The items.

        Raises:
            ProtocolError: If ``items`` is no sequence of them.

        """
        if isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(items, Iterable):
            raise ProtocolError(f'{self.alias}: {name} invalid: {items!r}')
        values = tuple(items)
        if entries and not all(isinstance(value, Mapping) for value in values):
            raise ProtocolError(f'{self.alias}: {name} invalid entry: {values!r}')
        return values
