# -*- coding: utf-8 -*-
"""TALI - Transport Adapter Layer Interface
==============================================

.. module:: pcapkit.protocols.application.tali.protocol

:mod:`pcapkit.protocols.application.tali.protocol` holds
:class:`~pcapkit.protocols.application.tali.protocol.TALI`, the base of the family
of the Tekelec Transport Adapter Layer Interface (TALI) [:rfc:`3094`], which carries
SS7 MTP3, ISUP and SCCP traffic over IP, and
:class:`~pcapkit.protocols.application.tali.protocol.TALIContext`, which names the
version of an association. It is bound to SCTP payload protocol identifier 9
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.TALI`).

.. versionadded:: 1.12.0

"""
import abc
from typing import TYPE_CHECKING, cast

from pcapkit.corekit.context import ContextRegistry, ProtocolContext
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.tali.const import (TALI_HEADER_LENGTH, TALI_OPCODES,
                                                      TALI_OPERATION, TALI_OPERATION_LENGTH,
                                                      TALI_PRIMITIVE, TALI_PRIMITIVE_LENGTH,
                                                      TALI_SYNC, TALI_VERSIONS)
from pcapkit.protocols.application.tali.data import TALI as Data_TALI
from pcapkit.protocols.application.tali.schema import TALI as Schema_TALI
from pcapkit.protocols.protocol import _nothing_to_parse, _read_ahead
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['TALI', 'TALIContext']

#: tuple[tuple[str, ModuleDescriptor[TALI]], ...]: Each version and the member that
#: reads it, in the order :meth:`TALI._member_of` prefers them, resolved there rather
#: than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS = (
    ('1.0', ModuleDescriptor('pcapkit.protocols.application.taliv1.protocol', 'TALIv1')),
    ('2.0', ModuleDescriptor('pcapkit.protocols.application.taliv2.protocol', 'TALIv2')),
)  # type: tuple[tuple[str, ModuleDescriptor[TALI]], ...]


class TALIContext(ProtocolContext):
    """The TALI version of an association, which its messages do not carry.

    The versions take other LENGTH values for some OPCODEs, and version 2.0 adds
    the ``mgmt``, ``xsrv`` and ``spcl`` OPCODEs and their PRIMITIVE
    (:rfc:`3094#section-4.5`), but a message names no version. One context covers
    every association of a parse or an extraction, so the version is the caller's
    to give; through :class:`TALI`, it names the member that parses and builds, and a
    member refuses one naming another version.

    Args:
        version: TALI version of the association, ``'1.0'`` or ``'2.0'``.

    Raises:
        ProtocolError: If ``version`` is not ``'1.0'`` or ``'2.0'``.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def version(self) -> 'Literal["1.0", "2.0"]':
        """TALI version of the association, ``'1.0'`` or ``'2.0'``."""
        return self.__version__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["TALI"]]':
        """Index ID of the protocol this context applies to."""
        return ('TALI',)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, version: 'Literal["1.0", "2.0"]') -> 'None':
        if not isinstance(version, str) or version not in TALI_VERSIONS:
            raise ProtocolError(f'TALI: invalid version: {version!r}')
        self.__version__ = version  # type: Literal["1.0", "2.0"]

    def __repr__(self) -> 'str':
        """Representation of the context, naming its version."""
        return f'{type(self).__name__}({self.__version__!r})'


class TALI(Application[Data_TALI, Schema_TALI],
           data=Data_TALI, schema=Schema_TALI):
    """This class implements all versions of Transport Adapter Layer Interface.

    - TALI version 1.0 (:class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`),
      of the LENGTH values of Table 3 (:rfc:`3094#section-3.1`)
    - TALI version 2.0 (:class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2`),
      of those of Table 11 (:rfc:`3094#section-4.5`)

    An SCTP user message is one message: the SYNC, OPCODE and LENGTH, then the data
    payload LENGTH gives, its integers least significant octet first
    (:rfc:`3094#section-3.1`). The data payload of an ``mgmt``, an ``xsrv`` and an
    ``spcl`` message opens with its PRIMITIVE (:rfc:`3094#section-4.4`), and that of
    an ``mgmt`` with the Primitive Operation next, where it has octets for one
    (:rfc:`3094#section-4.5.1`); the rest is kept as octets, its format being that
    of the SS7 layer or of the primitive. A SYNC other than ``TALI`` and an OPCODE
    :rfc:`3094` does not define are refused, as no format is known for either. So is
    an ``mgmt``, an ``xsrv`` and an ``spcl`` message too short for its PRIMITIVE, in
    either member: the format of version 2.0, the only one its OPCODE has, opens with
    the PRIMITIVE, and version 1.0 gives none other to read it by.

    A LENGTH outside the values its OPCODE takes in the member's version, and in
    version 1.0 an OPCODE of version 2.0 with its PRIMITIVE, warn on a parse and are
    refused on a construction, as :ref:`rfc-conformance` has it.

    It is abstract, as :class:`~pcapkit.protocols.application.ospf.protocol.OSPF` is,
    each member giving the version it reads, and dispatches on both paths, never
    giving an instance of this class (:issue:`2524`). A message names no version, so
    the member is the one a :class:`TALIContext` names; without one, the first whose
    LENGTH values take the OPCODE and LENGTH of the octets, of the fields or of the
    data given, then the first whose OPCODEs hold the OPCODE, and failing that
    version 1.0, whose parse refuses the message. Version 1.0 comes first, as each end
    assumes it until a ``moni`` announces 2.0 (:rfc:`3094#section-4.3`). Fields and
    data of no OPCODE :rfc:`3094` defines are refused, as no member has a format for
    them. See :meth:`__new__`. A member, and a subclass outside
    the members, refuses a :class:`TALIContext` naming a version other than its own,
    as :class:`~pcapkit.protocols.application.ospf.protocol.OSPF` refuses a foreign
    ``version`` (:meth:`_initialise`).

    """

    #: The context :meth:`__new__` probed on this class, which :meth:`_initialise`
    #: takes over the ``context`` it is given, since an iterator the probe has
    #: consumed no longer holds it. Set for that call alone; otherwise :data:`None`.
    _probed_context: 'Optional[ContextRegistry]' = None

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    @abc.abstractmethod
    def _version(self) -> 'Literal["1.0", "2.0"]':
        """TALI version the member reads, whose LENGTH values it checks a message against.

        Each member sets it to its key of
        :data:`~pcapkit.protocols.application.tali.const.TALI_VERSIONS`.

        """

    @property
    def name(self) -> 'str':
        """Name of current protocol."""
        return f'Transport Adapter Layer Interface version {self._version}'

    #: NOTE: On the base, as OSPF's is, so a consumer finds ``tali`` whichever
    #: version was read.
    @property
    def info_name(self) -> 'Literal["tali"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'tali'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["TALIv1"], Literal["TALIv2"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, each member's name, as
            :meth:`OSPF.id <pcapkit.protocols.application.ospf.protocol.OSPF.id>`
            lists its own; each member narrows it to its own name.

        """
        return ('TALIv1', 'TALIv2')

    @classmethod
    def from_fields(cls, *,
                    context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                    **fields: 'Any') -> 'Self':
        """Construct a protocol instance from its fields.

        Args:
            context: As :meth:`Protocol.from_fields
                <pcapkit.protocols.protocol.Protocol.from_fields>`.
            **fields: As :meth:`Protocol.from_fields
                <pcapkit.protocols.protocol.Protocol.from_fields>`.

        Returns:
            Protocol instance; on this class, an instance of the member
            :meth:`_member_of` picks for ``context`` and the message ``fields``
            make.

        Raises:
            ProtocolError: On this class, if ``opcode`` is not an OPCODE
                :rfc:`3094` defines.

        """
        if cls is not TALI:
            return super().from_fields(context=context, **fields)
        registry = cls._registry_of(context)
        member = cls._member_of(registry, *cls._message_of_fields(fields))
        return cast('Self', member.from_fields(context=registry, **fields))

    @classmethod
    def from_data(cls, data: 'Data_TALI | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the member
            :meth:`_member_of` picks for the ``context`` and the message ``data``
            makes, as :meth:`from_fields` does.

        Raises:
            ProtocolError: On this class, if ``data`` has no OPCODE :rfc:`3094`
                defines.

        """
        if cls is not TALI:
            return super().from_data(data, **kwargs)
        kwargs['context'] = cls._registry_of(kwargs.get('context'))
        fields = {key: data.get(key) for key in ('opcode', 'primitive', 'operation', 'data')}
        member = cls._member_of(kwargs['context'], *cls._message_of_fields({**fields, **kwargs}))
        return cast('Self', member.from_data(data, **kwargs))

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_TALI':  # pylint: disable=unused-argument
        """Read Transport Adapter Layer Interface (TALI).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is malformed, of a SYNC other than
                ``TALI`` or of an OPCODE :rfc:`3094` does not define, or if octets
                follow it; or, on a construction, if its LENGTH is outside the
                values its OPCODE takes, or its OPCODE is not of the member's
                version.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, its LENGTH is outside
                those values, or its OPCODE is not of that version.

        """
        data = self.__header__.data
        if len(data) < TALI_HEADER_LENGTH:
            raise ProtocolError(f'TALI: invalid format: {len(data)} octet(s) for the header')
        if data[:4] != TALI_SYNC:
            raise ProtocolError(f'TALI: invalid sync: {data[:4]!r}')
        opcode = data[4:8].decode('latin-1')
        if opcode not in TALI_OPCODES:
            raise ProtocolError(f'TALI: unsupported opcode: {data[4:8]!r}')
        size = int.from_bytes(data[8:10], 'little')
        if TALI_HEADER_LENGTH + size != len(data):
            raise ProtocolError(f'TALI: invalid length: {size}, of {len(data) - TALI_HEADER_LENGTH} octet(s)')
        if opcode in TALI_PRIMITIVE and size < TALI_PRIMITIVE_LENGTH:
            raise ProtocolError(f'TALI: invalid length: {size} of {opcode!r}, too short for the primitive')
        self._read_version(opcode, size)

        payload = data[TALI_HEADER_LENGTH:]
        if opcode not in TALI_PRIMITIVE:
            return Data_TALI(opcode=opcode, length=size, data=payload)
        primitive, payload = payload[:TALI_PRIMITIVE_LENGTH], payload[TALI_PRIMITIVE_LENGTH:]
        if opcode != TALI_OPERATION or len(payload) < TALI_OPERATION_LENGTH:
            tali = Data_TALI(opcode=opcode, length=size, data=payload)
            tali.__update__(primitive=primitive)
            return tali
        tali = Data_TALI(opcode=opcode, length=size, data=payload[TALI_OPERATION_LENGTH:])
        tali.__update__(primitive=primitive,
                        operation=int.from_bytes(payload[:TALI_OPERATION_LENGTH], 'little'))
        return tali

    def make(self, *,
             opcode: 'Optional[str]' = None,
             primitive: 'Optional[bytes | bytearray]' = None,
             operation: 'Optional[int]' = None,
             data: 'bytes | bytearray' = b'',
             **kwargs: 'Any') -> 'Schema_TALI':
        """Make (construct) packet data.

        Args:
            opcode: OPCODE, its four ASCII characters.
            primitive: PRIMITIVE, of an ``mgmt``, an ``xsrv`` and an ``spcl``
                message alone.
            operation: Primitive Operation, of an ``mgmt`` message alone;
                :obj:`None` for none, where ``data`` is shorter than one.
            data: Data payload, after the PRIMITIVE and the Primitive Operation.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``opcode`` is not given or is not an OPCODE
                :rfc:`3094` defines; if ``primitive`` is given for another OPCODE,
                or is not given or not four octets for one of these; if
                ``operation`` is given for another OPCODE, does not fit in 32 bits,
                or is not given for an ``mgmt`` message whose ``data`` would read
                as one; or if the message is longer than its LENGTH takes.

        """
        if not isinstance(opcode, str) or opcode not in TALI_OPCODES:
            raise ProtocolError(f'TALI: unsupported opcode: {opcode!r}')
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'TALI: invalid data: {data!r}')
        payload = bytes(data)

        if opcode == TALI_OPERATION and operation is None and len(payload) >= TALI_OPERATION_LENGTH:
            raise ProtocolError(f'TALI: invalid operation: none given, but {len(payload)} octet(s) of data')
        if operation is not None:
            if opcode != TALI_OPERATION:
                raise ProtocolError(f'TALI: invalid operation: {operation!r} for {opcode!r}')
            value = self._make_uint(operation, bits=32, name='operation', alias='TALI')
            payload = value.to_bytes(TALI_OPERATION_LENGTH, 'little') + payload

        if (primitive is None) == (opcode in TALI_PRIMITIVE):
            raise ProtocolError(f'TALI: invalid primitive: {primitive!r} for {opcode!r}')
        if primitive is not None:
            if not isinstance(primitive, (bytes, bytearray)) or len(primitive) != TALI_PRIMITIVE_LENGTH:
                raise ProtocolError(f'TALI: invalid primitive: {primitive!r}')
            payload = bytes(primitive) + payload

        if len(payload) > 0xFFFF:
            raise ProtocolError(f'TALI: invalid length: {len(payload)} octet(s)')
        return Schema_TALI(data=TALI_SYNC + opcode.encode('ascii') + len(payload).to_bytes(2, 'little') + payload)

    ##########################################################################
    # Data models.
    ##########################################################################

    @_read_ahead
    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'TALI':
        """Create the member a parse or a construction of this class describes.

        The member is the one :meth:`_member_of` picks for the ``context`` keyword
        and the OPCODE and LENGTH of the octets, or of the message the fields make.
        That member's ``__init__`` then runs with the same arguments. A subclass of
        this class is created as itself.

        Args:
            file: Source packet stream, read here without being consumed where
                it can seek, else read once (:issue:`4072`); omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member, holding the context probed
            for :meth:`_initialise`.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: If, on this class, a construction's ``opcode`` is not an
                OPCODE :rfc:`3094` defines, or the octets within ``length`` are
                empty and no :class:`TALIContext` names the member (:issue:`3948`).

        .. versionchanged:: 1.13.0

           A stream that cannot seek is read once to pick the member, which parses
           those octets, rather than raising :exc:`OSError` (:issue:`4072`).

           The header is read within ``length``, so a ``length`` of zero refuses
           as an empty packet, rather than as a short header of the member the
           header past it names.

           :obj:`bytes` given a negative ``length`` pick it from all their octets,
           as a stream holding them does, rather than from all but the last
           ``-length`` (:issue:`4076`).

        """
        if cls is not TALI:
            return super().__new__(cls, file, length, **kwargs)
        registry = cls._registry_of(kwargs.get('context'))
        if file is NO_VALUE:
            member = cls._member_of(registry, *cls._message_of_fields(kwargs))
            self = member.__new__(member)
        else:
            # NOTE: ``_read_ahead`` hands on ``bytes`` as a stream holding them (#4076).
            file = cast('Optional[IO[bytes]]', file)
            if file is None:
                raise _nothing_to_parse(TALI)
            peek = TALI_HEADER_LENGTH if length is None else min(length, TALI_HEADER_LENGTH)
            offset = file.tell()
            head = file.read(peek)
            file.seek(offset)
            if not head and registry.match(TALIContext.protocol(), TALIContext) is None:
                raise ProtocolError('TALI: an empty packet names no member')
            opcode, size = None, 0  # type: Optional[str], int
            if len(head) == TALI_HEADER_LENGTH:
                opcode, size = head[4:8].decode('latin-1'), int.from_bytes(head[8:10], 'little')
            member = cls._member_of(registry, opcode, size)
            self = member.__new__(member, file, length, **kwargs)
        # NOTE: ``type.__call__`` hands ``__init__`` the ``context`` given, which the
        # probe has consumed if it is an iterator.
        self._probed_context = registry
        return self

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the octets of the header."""
        return TALI_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_TALI') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction; a field ``data`` lacks, as a
            hand-written :obj:`dict` may, is left to :meth:`make`, which refuses a
            missing ``opcode``.

        """
        return {key: data[key] for key in ('opcode', 'primitive', 'operation', 'data') if key in data}

    def _read_version(self, opcode: 'str', size: 'int') -> 'None':
        """Check the OPCODE and its LENGTH against the member's version.

        Args:
            opcode: The OPCODE, one :rfc:`3094` defines.
            size: The LENGTH.

        """
        lengths = TALI_VERSIONS[self._version]
        if opcode not in lengths:
            nonconforming(f'TALI: invalid opcode: {opcode!r}, with its primitive, not of version '
                          f'{self._version}')
            return
        least, most = lengths[opcode]
        if not least <= size <= most:
            nonconforming(f'TALI: invalid length: {size} of {opcode!r}, not {least} to {most} '
                          f'in version {self._version}')

    def _initialise(self, layer: 'Optional[str]' = None,
                    protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                    context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                    ) -> 'None':
        """Set the stops, the context and the termination flag of this instance.

        As :meth:`Protocol._initialise
        <pcapkit.protocols.protocol.Protocol._initialise>`, which a parse, a
        construction, :meth:`from_fields` and :meth:`from_data` each call, with the
        context :meth:`__new__` probed, where it did, over ``context``.

        Args:
            layer: Parse packet until such layer.
            protocol: Parse packet until such protocol.
            context: Caller supplied parsing context.

        Raises:
            ProtocolError: If the context holds a :class:`TALIContext` naming a
                version other than this class's own.

        """
        registry = self.__dict__.pop('_probed_context', None)
        if registry is None:
            registry = self._registry_of(context)
        found = registry.match(TALIContext.protocol(), TALIContext)
        if found is not None and found.version != self._version:
            raise ProtocolError(f'{type(self).__name__}: no version of its own to match {found!r}')
        super()._initialise(layer, protocol, registry)

    @staticmethod
    def _member_of(registry: 'ContextRegistry', opcode: 'Optional[str]', size: 'int') -> 'Type[TALI]':
        """The member that parses or builds a message.

        Args:
            registry: Caller supplied context, as a registry.
            opcode: The OPCODE of the message, or :obj:`None` where its octets
                have none to read.
            size: Its LENGTH.

        Returns:
            The member the :class:`TALIContext` in ``registry`` names; without one,
            the first member, in version order, whose LENGTH values take
            ``opcode`` at ``size``, else the first whose OPCODEs hold ``opcode``,
            else :class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1`,
            whose parse then refuses the octets.

        """
        found = registry.match(TALIContext.protocol(), TALIContext)
        if found is not None:
            return dict(_MEMBERS)[found.version].klass
        holds = [(TALI_VERSIONS[version][opcode], member) for version, member in _MEMBERS
                 if opcode in TALI_VERSIONS[version]]
        for (least, most), member in holds:
            if least <= size <= most:
                return member.klass
        if holds:
            return holds[0][1].klass
        return _MEMBERS[0][1].klass

    @staticmethod
    def _message_of_fields(fields: 'Mapping[str, Any]') -> 'tuple[str, int]':
        """The OPCODE and the LENGTH of the message the fields of a construction make.

        Args:
            fields: Construction keywords.

        Returns:
            The ``opcode``, and the octets of the ``primitive``, the ``operation``
            and the ``data``; a field :meth:`make` refuses counts as no octets.

        Raises:
            ProtocolError: If ``opcode`` is not an OPCODE :rfc:`3094` defines, as
                no member has a format for it, whatever a context names.

        """
        opcode = fields.get('opcode')
        if not isinstance(opcode, str) or opcode not in TALI_OPCODES:
            raise ProtocolError(f'TALI: unsupported opcode: {opcode!r}')
        size = 0 if fields.get('operation') is None else TALI_OPERATION_LENGTH
        for key in ('primitive', 'data'):
            value = fields.get(key)
            if isinstance(value, (bytes, bytearray)):
                size += len(value)
        return opcode, size

    @staticmethod
    def _registry_of(context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]',  # pylint: disable=line-too-long
                     ) -> 'ContextRegistry':
        """The registry of a caller supplied context, made once.

        Args:
            context: Caller supplied context, as for a parse.

        Returns:
            ``context`` itself where it is a registry, as :meth:`_initialise`
            adopts one; else the registry
            :meth:`ContextRegistry.make <pcapkit.corekit.context.ContextRegistry.make>`
            makes of it, which consumes an iterator.

        """
        return context if isinstance(context, ContextRegistry) else ContextRegistry.make(context)
