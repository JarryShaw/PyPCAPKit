# -*- coding: utf-8 -*-
"""IGMP - Internet Group Management Protocol
===============================================

.. module:: pcapkit.protocols.internet.igmp.protocol

:mod:`pcapkit.protocols.internet.igmp.protocol` contains
:class:`~pcapkit.protocols.internet.igmp.protocol.IGMP`, the abstract base of
IGMPv1 (:rfc:`1112`), IGMPv2 (:rfc:`2236`) and IGMPv3 (:rfc:`3376`) messages.
IGMPv1 and IGMPv2 share one 8-octet layout, so the base holds that shared
schema, data model and read path. :class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`,
:class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2` and
:class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3` set :attr:`version`; IGMPv3's
wire format differs materially (a Query's source-list extension, a Report's
group-record list), so it carries its own schema and data model instead. The
registry entry for IP protocol 2 is this base, and :meth:`IGMP._dispatch
<pcapkit.protocols.internet.igmp.protocol.IGMP._dispatch>` picks the version class.
Constructing the base gives the class its ``version`` keyword names; without it,
octets give the class ``_dispatch`` picks, and fields are refused.
:meth:`~pcapkit.protocols.internet.igmp.protocol.IGMP.from_data` gives the class the
``version`` of its data names, which each data model carries and no octet does
(:issue:`2574`). Every version's checksum covers the whole message, with no
pseudo-header, so the base verifies it for each of them (:issue:`2618`).

.. versionadded:: 1.6.0

"""

import abc
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.igmp.type import Type as Enum_Type
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.io import _read_stream
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.internet.igmp.data import IGMP as Data_IGMP
from pcapkit.protocols.internet.igmp.schema import IGMP as Schema_IGMP
from pcapkit.protocols.internet.internet import Internet
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse, _read_ahead
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import IO, Any, Iterable, Literal, Mapping, Optional, Type

    from typing_extensions import Self

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.misc.raw.protocol import Raw
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['IGMP']

#: tuple[tuple[int, ModuleDescriptor[IGMP]], ...]: Each version and the class
#: :meth:`IGMP._member_of_version` picks for it, resolved there rather than imported,
#: so a version's first import holds :data:`~pcapkit.utilities.importlib.import_lock`
#: (:issue:`2771`).
_MEMBERS = (
    (1, ModuleDescriptor('pcapkit.protocols.internet.igmpv1.protocol', 'IGMPv1')),
    (2, ModuleDescriptor('pcapkit.protocols.internet.igmpv2.protocol', 'IGMPv2')),
    (3, ModuleDescriptor('pcapkit.protocols.internet.igmpv3.protocol', 'IGMPv3')),
)  # type: tuple[tuple[int, ModuleDescriptor[IGMP]], ...]


class IGMP(Internet[_PT, _ST], Generic[_PT, _ST],
           schema=Schema_IGMP, data=Data_IGMP):
    """This class implements Internet Group Management Protocol.

    The class is abstract: :attr:`version` is set by the concrete IGMPv1,
    IGMPv2 and IGMPv3 classes. :meth:`read` refuses a message that
    :meth:`_classify` does not place in :attr:`version`.

    It dispatches on both paths, never giving an instance of this class
    (:issue:`2574`). ``version`` names the version class; without it, octets
    give the one :meth:`_dispatch` picks, and fields are refused, since no field
    picks a class. :meth:`from_data` reads the ``version`` of its data. See
    :meth:`__new__`.

    The checksum of every version is verified on read under
    :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, unless the enclosing IP
    layer is a fragment, see :meth:`_verify_checksum`; :meth:`make` computes
    one it is not given.

    """

    #: ``version``, which names the member and which :meth:`make` does not
    #: take, as a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Group Management Protocol"]':
        """Name of corresponding protocol."""
        return 'Internet Group Management Protocol'

    @property
    @abc.abstractmethod
    def version(self) -> 'Literal[1, 2, 3]':
        """IGMP version this class reads, ``1``, ``2`` or ``3``."""

    @property
    def alias(self) -> 'str':
        """Acronym of corresponding protocol, :rfc:`3376`'s ``'IGMP'``; each version class names its own.

        .. versionchanged:: 1.12.0

           Was ``'IGMPv'`` plus :attr:`version` (:issue:`3719`).

        """
        return 'IGMP'

    @property
    def length(self) -> 'Literal[8]':
        """Header length of current protocol."""
        return 8

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["IGMP"], Literal["IGMPv2"], Literal["IGMPv3"]]':
        """Index ID of the protocol.

        :rfc:`1112` names the protocol ``IGMP``, without a version, the same
        shape :class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` takes for
        :rfc:`792` -- so the family base's own name doubles as IGMPv1's
        canonical name. :rfc:`2236` and :rfc:`3376` name IGMPv2 and IGMPv3
        with their own versions.

        Returns:
            Index ID of the protocol, the family name and the IGMPv2 and
            IGMPv3 names; the concrete IGMPv1, IGMPv2 and IGMPv3 classes
            narrow it to their own canonical name.

        """
        return ('IGMP', 'IGMPv2', 'IGMPv3')

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> '_PT':
        """Read Internet Group Management Protocol.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Raises:
            ProtocolError: If :meth:`_classify` does not place the message in
                :attr:`version`.

        Returns:
            Parsed packet data.

        """
        if length is None:
            length = len(self)
        schema = cast('Schema_IGMP', self.__header__)

        if self._classify(schema.type, schema.max_resp_time, length) != self.version:
            raise ProtocolError(f'{self.alias}: {schema.type!r} is not an IGMPv{self.version} '
                                f'message ({length} octets)')

        igmp = cast('_PT', Data_IGMP(
            version=self.version,  # type: ignore[arg-type]
            type=schema.type,
            max_resp_time=schema.max_resp_time,
            checksum=schema.checksum,
            group=schema.group,
        ))
        self._verify_checksum(igmp, schema.checksum, length)
        # NOTE: IGMPv1/v2 has no next-protocol field, so trailing octets stay
        # as ``Raw``.
        return self._decode_next_layer(igmp, None, length - self.length)

    def make(self, *,
             type: 'Enum_Type | int' = Enum_Type.IGMP_Membership_Query,
             max_resp_time: 'int' = 0,
             checksum: 'Optional[bytes]' = None,
             group: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> '_ST':
        """Make (construct) packet data.

        The version of a constructed message is decided by its ``type``,
        ``max_resp_time`` and length (see :meth:`_classify`), not by the class
        that built it.

        Args:
            type: Message type.
            max_resp_time: Max response time, in tenths of a second; zero for
                an IGMPv1 message.
            checksum: Checksum over the message with this field zeroed, no
                pseudo-header (:rfc:`2236#section-2.3`); if :data:`None`,
                computed over the message, ``payload`` included, when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off.
            group: Group address; ``0.0.0.0`` for a General Query.
            payload: Payload of current instance.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name, a :obj:`bool`, or a member
                or code outside 0 to 255, ``max_resp_time`` is not a
                non-:obj:`bool` integer from 0 to 255, or ``checksum`` is not
                two octets.

        """
        type_value = self._make_index(type, Enum_Type, bits=8, name='type')
        max_resp_time = self._make_uint(max_resp_time, bits=8, name='max_resp_time')

        schema = Schema_IGMP(
            type=type_value,
            max_resp_time=max_resp_time,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            group=group,
            payload=payload,
        )

        if checksum is None and config.CHECKSUM_COMPUTE:
            from pcapkit.corekit.checksum.internet import compute_checksum  # isort: skip # pylint: disable=import-outside-toplevel
            schema.checksum = compute_checksum(schema.pack())
        return schema  # type: ignore[return-value]

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the version class
            the ``version`` of ``data`` names, which every IGMP data model
            carries (:issue:`2574`).

        Raises:
            ProtocolError: If ``data`` carries no ``version``, or one that names
                no version class, on this class.

        """
        if cls is not IGMP:
            return super().from_data(data, **kwargs)
        version = data.get('version')
        if version is None:
            raise ProtocolError('IGMP: invalid data: must carry a version of 1, 2 or 3')
        member = cls._member_of_version(version)
        return cast('Self', member.from_data(data, **kwargs))

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.IGMP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object."""
        return 8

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
            version: Version of IGMP, ``1``, ``2`` or ``3``: the class :meth:`__new__` picks, which must be this
                class's own.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If ``version`` names no version class, or is not this
                class's own :attr:`version`, which every IGMP class states, a
                subclass outside the members included.

        .. versionchanged:: 1.8.0

           ``version`` is checked against the class, as
           :meth:`from_fields` checks it, rather than handed on (:issue:`2840`).

        """
        if file is NO_VALUE:
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._construction_member({'version': version})
        # NOTE: ``_parse``, as the base's ``__init__`` takes no ``version`` (#2840).
        self._parse(file, length, fields, layer=layer, protocol=protocol, context=context)

    @_read_ahead
    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'IGMP':
        """Create the version class a parse or a construction of this class describes.

        The ``version`` keyword names the class. Without it, the octets give the
        class :meth:`_dispatch` picks, and fields are refused. That class's
        ``__init__`` then runs with the same arguments. A subclass of this class
        is created as itself.

        Args:
            file: Source packet stream, read here without being consumed where
                it can seek, else read once (:issue:`4072`); omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the version class.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if ``version`` names no version class;
                if, without it, the octets are no version's message; or if fields
                come without it.

        .. versionchanged:: 1.13.0

           A stream that cannot seek is read once to pick the member, which parses
           those octets, rather than raising :exc:`OSError` (:issue:`4072`).
           :obj:`bytes` given a negative ``length`` pick it from all their octets,
           as a stream holding them does, rather than from all but the last
           ``-length`` (:issue:`4076`).
           A stream given a ``length`` past what one read can take parses its
           octets, rather than raising :exc:`OverflowError` or
           :exc:`MemoryError` (:issue:`4092`).

        """
        if cls is not IGMP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        # NOTE: ``_read_ahead`` hands on ``bytes`` as a stream holding them (#4076).
        file = cast('Optional[IO[bytes]]', file)
        if file is None:
            raise _nothing_to_parse(IGMP)
        version = kwargs.get('version')
        if version is not None:
            member = cls._member_of_version(version)
        else:
            offset = file.tell()
            data = _read_stream(file, length)
            file.seek(offset)
            from pcapkit.protocols.misc.raw.protocol import Raw  # isort: skip # pylint: disable=import-outside-toplevel

            picked = cls._dispatch(data, len(data))
            if picked is Raw:
                raise ProtocolError('IGMP: unknown version')
            member = cast('Type[IGMP]', picked)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IGMP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'version': data.get('version'),
            'type': data.type,
            'max_resp_time': data.max_resp_time,
            'checksum': data.checksum,
            'group': data.group,
            'payload': cls._make_payload(data),
        }

    @classmethod
    def _classify(cls, type: 'Enum_Type | int', max_resp_time: 'int',
                  length: 'int') -> 'Literal[0, 1, 2, 3]':
        """Classify a parsed IGMP header as IGMPv1, IGMPv2 or IGMPv3.

        A Membership Query is IGMPv1/v2 only at exactly 8 octets: IGMPv1 if
        ``max_resp_time`` is zero, IGMPv2 otherwise. A Membership Query of 12
        or more octets is IGMPv3's Query, carrying the source-list extension
        (:rfc:`3376#section-7.1`); one of 9 to 11 octets is neither and is
        ignored. The IGMPv3 Membership Report (``0x22``) is always IGMPv3,
        whatever its length.

        Args:
            type: The header's message type.
            max_resp_time: The header's max response time (the raw Max Resp
                Code octet; unused for a type whose version does not depend
                on it).
            length: The whole IGMP message's length, in octets.

        Returns:
            ``1``, ``2`` or ``3`` for that version, ``0`` for none of them.

        """
        if type == Enum_Type.IGMPv1_Membership_Report:
            return 1
        if type in (Enum_Type.IGMPv2_Membership_Report, Enum_Type.IGMPv2_Leave_Group):
            return 2
        if type == Enum_Type.IGMPv3_Membership_Report:
            return 3
        if type == Enum_Type.IGMP_Membership_Query:
            if length == 8:
                return 2 if max_resp_time else 1
            if length >= 12:
                return 3
            return 0
        return 0

    def _verify_checksum(self, igmp: '_PT', checksum: 'bytes', length: 'int') -> 'None':
        """Record on ``igmp`` the outcome of verifying the message's checksum.

        Only under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, as
        ``checksum_status``. Every version's checksum covers the whole message,
        the entire IP payload, with no pseudo-header (:rfc:`2236#section-2.3`,
        :rfc:`3376#section-4.1.2`, :rfc:`3376#section-4.2.2`). That holds for
        IGMPv1 as well: :rfc:`1112` defines an 8-octet message, and :rfc:`2236`,
        which updates it, sums a longer one whole (:rfc:`2236#section-2.5`). See
        :func:`~pcapkit.corekit.checksum.internet.verify_message`. A message the
        data ends inside, as its header's ``__short_read__`` records, is
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
        (:issue:`2689`).

        Args:
            igmp: Parsed message data.
            checksum: The checksum field, as on the wire.
            length: The whole message's length, in octets.

        """
        if config.CHECKSUM_VERIFY:
            from pcapkit.corekit.checksum.internet import (  # isort: skip # pylint: disable=import-outside-toplevel
                ChecksumStatus, verify_message)
            # NOTE: The checksum covers the whole message, so a message the data
            # ends inside leaves part of what it covers uncaptured (#2689).
            if cut_at(self.__header__) is not None:
                status = ChecksumStatus.TRUNCATED
            else:
                status = verify_message(self.alias, self._data, checksum, length=length)
            igmp.__update__([
                ('checksum_status', status),
            ])

    @classmethod
    def _dispatch(cls, data: 'bytes', length: 'int') -> 'Type[ProtocolBase] | Type[Raw]':
        """Pick the class that parses the IGMP message at the start of ``data``.

        The type and max response time are the first two octets, read here
        before any class is built, and :meth:`_classify` decides the version.

        Args:
            data: Payload of the IP layer, starting at the IGMP message.
            length: The IGMP message's length, in octets.

        Returns:
            :class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`,
            :class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2` or
            :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3` for the version
            the message classifies as; :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            for any other message, which then keeps its octets undissected.

        """
        from pcapkit.protocols.misc.raw.protocol import Raw  # isort: skip # pylint: disable=import-outside-toplevel

        if len(data) < 2:
            return Raw
        version = cls._classify(data[0], data[1], length)
        return cls._member_of_version(version) if version else Raw

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[IGMP]':
        """The version class a ``version`` of ``1``, ``2`` or ``3`` names.

        Args:
            version: Version of IGMP, as :meth:`_classify` returns it or the
                ``version`` keyword gives it.

        Returns:
            :class:`~pcapkit.protocols.internet.igmpv1.protocol.IGMPv1`,
            :class:`~pcapkit.protocols.internet.igmpv2.protocol.IGMPv2` or
            :class:`~pcapkit.protocols.internet.igmpv3.protocol.IGMPv3`.

        Raises:
            ProtocolError: If ``version`` names none of them, or is no
                :obj:`int`: a :obj:`bool` or a :obj:`float` is refused even
                where it equals one.

        """
        if isinstance(version, int) and not isinstance(version, bool):
            for number, member in _MEMBERS:
                if version == number:
                    return member.klass
        raise ProtocolError(f'IGMP: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The version class :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the version class ``version`` names; on another, the class
        itself, whose :attr:`version` ``version`` must be. ``version`` is taken out
        of ``fields``, as :meth:`make` does not read it.

        Args:
            fields: Construction keywords.

        Returns:
            The version class, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing; if it names
                no version class; or if it is not the class's own
                :attr:`version`.

        .. versionadded:: 1.8.0

        """
        version = fields.pop('version', None)
        if cls is IGMP:
            if version is None:
                raise ProtocolError('IGMP: no version to build with; pass version=1, 2 or 3')
            return cast('Type[Self]', cls._member_of_version(version))
        if version is not None:
            cls._member_of_version(version)
            # NOTE: ``version`` is a property, read as ``__init__`` reads it, off a bare instance.
            if version != cls.__new__(cls).version:
                raise ProtocolError(f'{cls.__name__}: version={version!r} '
                                    'names another member')
        return cls
