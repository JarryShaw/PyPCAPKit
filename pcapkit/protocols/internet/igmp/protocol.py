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
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (MESSAGE, Checksum, Context, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.family import VersionedBase
from pcapkit.protocols.internet.igmp.data import IGMP as Data_IGMP
from pcapkit.protocols.internet.igmp.schema import IGMP as Schema_IGMP
from pcapkit.protocols.internet.internet import Internet
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import IO, Any, Iterable, Literal, Mapping, Optional, Type

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.misc.raw.protocol import Raw
    from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName
    from pcapkit.protocols.schema import Schema

__all__ = ['IGMP']

#: tuple[tuple[int, ModuleDescriptor[IGMP]], ...]: Each version and its class,
#: resolved on first use rather than imported, so a version's first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS = (
    (1, ModuleDescriptor('pcapkit.protocols.internet.igmpv1.protocol', 'IGMPv1')),
    (2, ModuleDescriptor('pcapkit.protocols.internet.igmpv2.protocol', 'IGMPv2')),
    (3, ModuleDescriptor('pcapkit.protocols.internet.igmpv3.protocol', 'IGMPv3')),
)  # type: tuple[tuple[int, ModuleDescriptor[IGMP]], ...]


def _read_cover(layer: 'IGMP', octets: 'bytes', schema: 'Schema', context: 'Context') -> 'Cover | ChecksumStatus':  # pylint: disable=unused-argument
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum: the header, or the body of an
            IGMPv3 message.
        context: What the enclosing layer handed the layer.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` where
        the header records a cut, which leaves part of what the checksum covers
        uncaptured (:issue:`2689`); otherwise the message, to the length the
        enclosing layer gives. Every version's checksum covers the whole message,
        the entire IP payload, with no pseudo-header (:rfc:`2236#section-2.3`,
        :rfc:`3376#section-4.1.2`, :rfc:`3376#section-4.2.2`). That holds for
        IGMPv1 as well: :rfc:`1112` defines an 8-octet message, and :rfc:`2236`,
        which updates it, sums a longer one whole (:rfc:`2236#section-2.5`).

    """
    if cut_at(layer.__header__) is not None:
        return ChecksumStatus.TRUNCATED
    return Cover(octets, {'length': context.length})


class IGMP(VersionedBase[_PT, _ST], Internet[_PT, _ST], Generic[_PT, _ST],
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
    layer is a fragment, see :attr:`__checksum__`; :meth:`make` computes one it
    is not given.

    .. versionchanged:: 1.13.0

       A stream that cannot seek is read once to pick the member, which parses
       those octets, rather than raising :exc:`OSError` (:issue:`4072`).

    """

    #: ``version``, which names the member and which :meth:`make` does not
    #: take, as a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    __members__ = tuple(member for _, member in _MEMBERS)
    __versions__ = _MEMBERS
    #: The data models carry ``version``, though no octet does (:issue:`2574`).
    __from_data__ = 'version'

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum every version declares, over the whole message alone, and
    #: reported truncated where the capture cut the message.
    __checksum__ = Checksum(field='checksum', algorithm=MESSAGE, read=_read_cover)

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
        verify_declared(self, igmp, Context(length=length))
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

        compute_declared(self, schema, checksum)
        return schema  # type: ignore[return-value]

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

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object."""
        return 8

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
    def _make_data(cls, data: 'Data_IGMP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``version``.

        .. versionchanged:: 1.13.0

           Derived from :attr:`__rebuild_aliases__` but for ``version``, so a field
           absent from ``data`` is left out, for :meth:`make`'s default (:issue:`4407`).

        """
        # NOTE: ``version`` picks the member to build, a keyword ``make`` lacks, so no entry can name it (#4407).
        return {**super()._make_data(data), 'version': data.get('version')}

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

    @classmethod
    def _member_of_octets(cls, head: 'bytes', context: 'Any') -> 'Type[IGMP]':  # pylint: disable=unused-argument
        """The version class :meth:`_dispatch` picks for the message ``head`` holds.

        Args:
            head: The whole message, as far as ``length`` reaches.
            context: The ``context`` of the parse, which IGMP does not read.

        Returns:
            The version class the message classifies as.

        Raises:
            ProtocolError: If it classifies as none.

        """
        from pcapkit.protocols.misc.raw.protocol import Raw  # isort: skip # pylint: disable=import-outside-toplevel

        member = cls._dispatch(head, len(head))
        if member is Raw:
            raise ProtocolError('IGMP: unknown version')
        return cast('Type[IGMP]', member)

    @classmethod
    def _check_version(cls, version: 'Any') -> 'None':
        """Check that a ``version`` given to a class beneath this one is its :attr:`version`.

        Every IGMP class states its :attr:`version`, a subclass outside the version
        classes included, so ``version`` is checked against that.

        Args:
            version: The ``version`` keyword.

        Raises:
            ProtocolError: If ``version`` names no version class, or is not this
                class's own :attr:`version`.

        """
        cls._member_of_version(version)
        # NOTE: ``version`` is a property, read as ``__init__`` reads it, off a bare instance.
        if version != cls.__new__(cls).version:
            raise ProtocolError(f'{cls.__name__}: version={version!r} names another member')
