# -*- coding: utf-8 -*-
"""SNMP - Simple Network Management Protocol
===============================================

.. module:: pcapkit.protocols.application.snmp.protocol

:mod:`pcapkit.protocols.application.snmp.protocol` holds
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, the abstract base of the
Simple Network Management Protocol (SNMP) family [*]_ at UDP ports 161 and 162
(:rfc:`1157#section-4`, :rfc:`3417#section-3`), :func:`load_pycrate`, which loads
the ASN.1 decoder its members use, and :class:`ValueType`, the alternatives of a
variable binding's value in the PDUs of :rfc:`3416`. Each version is a member of its
own, by the ``version`` field that opens every message:

.. list-table::
   :header-rows: 1

   * - ``version``
     - Class
     - Specification
   * - 0
     - :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`
     - :rfc:`1157`
   * - 1
     - :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`
     - :rfc:`1901`, :rfc:`3416`, :rfc:`3417`
   * - 3
     - :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`
     - :rfc:`3412`, :rfc:`3414`, :rfc:`3416`, :rfc:`3417`

Every version's message is a BER-encoded ``SEQUENCE`` whose first component is
that ``INTEGER``, as :rfc:`1157#section-4`, :rfc:`1901#section-3` and
:rfc:`3412#section-6` define it, so the base parses no more than it: it reads the
version with |pycrate|_'s BER codec and gives the member it names. The members'
layouts past it differ, so a parse of another version raises
:exc:`~pcapkit.utilities.exceptions.ProtocolError`, and behind UDP the message is
left :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. Reading the version needs
the optional |pycrate|_ dependency (``pip install pypcapkit[asn1]``); without it
every message is refused the same way, with a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning`.

SNMPv2c and SNMPv3 carry the same PDUs, so the base also holds what reads and
makes them, which those members share; SNMPv1's are its own. |pycrate|_ ships the
ASN.1 modules of :rfc:`1155` and :rfc:`1157` alone, so those of SNMPv2c and SNMPv3
are compiled by its ``pycrate_asn1c`` into
:mod:`pcapkit.protocols.application.snmp.asn1`, beside their sources (:issue:`3688`).

.. [*] https://en.wikipedia.org/wiki/Simple_Network_Management_Protocol

.. versionadded:: 1.12.0

"""
import collections.abc
import ipaddress
import sys
import threading
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.snmpv2.error_status import ErrorStatus as Enum_ErrorStatus
from pcapkit.const.snmpv2.pdu_type import PDUType as Enum_PDUType
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.snmp.const import (SNMP_ADDRESS_LENGTH, SNMP_BULK_FIELDS,
                                                      SNMP_INT32_MAX, SNMP_INT32_MIN,
                                                      SNMP_MAX_BINDINGS, SNMP_MIMIC_INT64,
                                                      SNMP_NULL_SYNTAX, SNMP_OID_ARCS,
                                                      SNMP_PDU_FIELDS, SNMP_SIMPLE_SYNTAX,
                                                      SNMP_STRING_MAX, SNMP_UINT32_MAX,
                                                      SNMP_UINT64_MAX, SNMP_VALUE_TYPES)
from pcapkit.protocols.application.snmp.data import PDU as Data_PDU
from pcapkit.protocols.application.snmp.data import BulkPDU as Data_BulkPDU
from pcapkit.protocols.application.snmp.data import Value as Data_Value
from pcapkit.protocols.application.snmp.data import VarBind as Data_VarBind
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import warn_missing_extra

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['SNMP', 'ValueType', 'load_pycrate']

#: Each version and the member that reads it, resolved in
#: :meth:`SNMP._member_of_version` rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS: 'tuple[tuple[int, ModuleDescriptor[SNMP]], ...]' = (
    (0, ModuleDescriptor('pcapkit.protocols.application.snmpv1.protocol', 'SNMPv1')),
    (1, ModuleDescriptor('pcapkit.protocols.application.snmpv2c.protocol', 'SNMPv2c')),
    (3, ModuleDescriptor('pcapkit.protocols.application.snmpv3.protocol', 'SNMPv3')),
)

#: The UDP port registry :meth:`SNMP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')

#: A class of the vendored modules of SNMPv2c and SNMPv3, resolved in
#: :func:`load_pycrate` rather than imported, as it imports |pycrate|_, so their
#: first import holds :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_VENDORED: 'ModuleDescriptor[Any]' = ModuleDescriptor('pcapkit.protocols.application.snmp.asn1._snmp',
                                                      'SNMPv2_PDU')

#: The loaded |pycrate|_ modules; see :func:`load_pycrate`. :data:`NotImplemented`
#: until the import is tried, and :data:`None` where |pycrate|_ is not installed, so
#: a capture full of SNMP pays for a failing import once.
_PYCRATE = NotImplemented  # type: Any

#: Guards the first import in :func:`load_pycrate`.
_PYCRATE_LOCK = threading.Lock()


def load_pycrate(action: 'str') -> 'Any':
    """Load the optional |pycrate|_ modules an SNMP message is read and made with.

    Args:
        action: What needs them, ``'decoding'`` or ``'encoding'``, for the warning
            and the error.

    Returns:
        A tuple of ``pycrate_asn1dir.SNMP``, its BER codec
        ``pycrate_asn1rt.codecs.ASN1CodecBER``, the bit buffer
        ``pycrate_core.charpy.Charpy`` it reads from, and
        :mod:`pcapkit.protocols.application.snmp.asn1._snmp`, the modules of
        SNMPv2c and SNMPv3, which import |pycrate|_ too.

    Raises:
        ProtocolError: If |pycrate|_ is not installed.

    Warns:
        MissingExtraWarning: If |pycrate|_ is not installed, the first time the
            ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

    """
    global _PYCRATE  # pylint: disable=global-statement

    if _PYCRATE is NotImplemented:
        with _PYCRATE_LOCK:
            if _PYCRATE is NotImplemented:
                try:
                    # pylint: disable=import-outside-toplevel
                    import pycrate_asn1dir.SNMP as module
                    from pycrate_asn1rt.codecs import ASN1CodecBER
                    from pycrate_core.charpy import Charpy

                    vendored = sys.modules[_VENDORED.klass.__module__]
                except ImportError:
                    _PYCRATE = None
                else:
                    _PYCRATE = (module, ASN1CodecBER, Charpy, vendored)
    if _PYCRATE is None:
        warn_missing_extra('asn1', f'{action} SNMP needs the optional "pycrate" dependency, '
                                   'which is not installed')
        raise ProtocolError(f'SNMP: {action} needs the optional "pycrate" dependency, '
                            'which is not installed; pip install pypcapkit[asn1]')
    return _PYCRATE


def _unbounded(spec: 'Any') -> 'Any':
    """Turn off the bound checks of a |pycrate|_ type and of every type beneath it.

    A private copy is read this way, so that a value past its range or a string of
    another size is read for the member to report; the shared objects keep checking
    them.

    Args:
        spec: The type, a private copy.

    Returns:
        ``spec``.

    """
    pending = [spec]
    while pending:
        node = pending.pop()
        node._SAFE_BND = False  # pylint: disable=protected-access
        children = getattr(node, '_cont', None)
        for child in children.values() if hasattr(children, 'values') else (children,):
            if hasattr(child, '_SAFE_BND'):
                pending.append(child)
    return spec


class ValueType(EnumLookup, StrEnum):
    """Which alternative a variable binding's value takes in the PDUs of
    :rfc:`3416#section-3`: one of ``ObjectSyntax``, ``unSpecified``, or an exception.

    The values are spelled as the ASN.1 identifiers, so that a name decoded by
    |pycrate|_ resolves by value, as for
    :class:`~pcapkit.protocols.application.snmpv1.protocol.Syntax`.

    """

    #: ``SimpleSyntax``'s Integer32.
    INTEGER = 'integer-value'
    #: ``SimpleSyntax``'s OCTET STRING.
    STRING = 'string-value'
    #: ``SimpleSyntax``'s OBJECT IDENTIFIER.
    OBJECT = 'objectID-value'
    #: ``ApplicationSyntax``'s IpAddress.
    ADDRESS = 'ipAddress-value'
    #: ``ApplicationSyntax``'s Counter32.
    COUNTER = 'counter-value'
    #: ``ApplicationSyntax``'s TimeTicks.
    TICKS = 'timeticks-value'
    #: ``ApplicationSyntax``'s Opaque.
    ARBITRARY = 'arbitrary-value'
    #: ``ApplicationSyntax``'s Counter64.
    BIG_COUNTER = 'big-counter-value'
    #: ``ApplicationSyntax``'s Unsigned32, which Gauge32 shares.
    UNSIGNED = 'unsigned-integer-value'
    #: ``unSpecified``, a NULL, in retrieval requests.
    UNSPECIFIED = 'unSpecified'
    #: The ``noSuchObject`` exception of a response.
    NO_SUCH_OBJECT = 'noSuchObject'
    #: The ``noSuchInstance`` exception of a response.
    NO_SUCH_INSTANCE = 'noSuchInstance'
    #: The ``endOfMibView`` exception of a response.
    END_OF_MIB_VIEW = 'endOfMibView'


class SNMP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in the SNMP family.

    - Simple Network Management Protocol
      (:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`) [:rfc:`1157`]
    - Community-based SNMPv2
      (:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`) [:rfc:`1901`]
    - SNMP version 3
      (:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`) [:rfc:`3412`]

    It is abstract, as :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` is, and
    takes the same shape (:ref:`protocol-family-dispatch`): ``version`` names the
    member; without it, octets give the one their ``version`` names, and fields are
    refused (:issue:`2574`). :meth:`from_data` reads the ``version`` of its data. See
    :meth:`__new__`.

    Note:
        The subpackage does not track the dispatch tier. SNMP is dispatched from
        :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
        at ports 161 and 162; it inspects and alters the variables of an agent's MIB
        rather than relaying packets, so it is an application protocol, as
        :rfc:`1157#section-4` calls it.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def alias(self) -> 'str':
        """Acronym of current protocol, the first name of its :meth:`id`."""
        return self.id()[0]

    #: NOTE: On the base, as L2TP's is, so a consumer finds ``snmp`` whichever
    #: version was on the wire.
    @property
    def info_name(self) -> 'Literal["snmp"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'snmp'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SNMP"], Literal["SNMPv2c"], Literal["SNMPv3"]]':
        """Index ID of the protocol.

        :rfc:`1157` names the version 0 protocol ``SNMP``, without a version, so the
        family's own name doubles as its canonical name, the shape
        :meth:`STP.id <pcapkit.protocols.application.stp.protocol.STP.id>` takes.

        Returns:
            Index ID of the protocol, the family name and the SNMPv2c and SNMPv3
            names; each member narrows it to its own canonical name.

        """
        return ('SNMP', 'SNMPv2c', 'SNMPv3')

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
            ProtocolError: If, on this class, ``data`` carries no ``version`` or
                one no member reads.

        """
        if cls is not SNMP:
            return super().from_data(data, **kwargs)
        member = cls._member_of_version(data.get('version'))
        return cast('Self', member.from_data(data, **kwargs))

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.snmp <pcapkit.const.reg.apptype.udp.UDP.snmp>`,
            UDP port 161, which every member inherits and
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            binds to this base, as it does port 162, ``snmptrap``
            (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.snmp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[20]':
        """Return an estimated length for the object: the shortest message, an
        SNMPv1 GetRequest-PDU with an empty community and no variable bindings."""
        return 20

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[0, 1, 3]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[0, 1, 3]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[0, 1, 3]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of SNMP, ``0``, ``1`` or ``3``: the member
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
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'SNMP':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member. Without it, the octets give the
        member their ``version`` names, as :meth:`_version_of` reads it, and fields
        are refused. That member's ``__init__`` then runs with the same arguments.
        A subclass of this class is created as itself.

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
                without it, the octets open with no ``version``, |pycrate|_ is not
                installed or no member reads their version; or if fields come
                without it.

        Warns:
            MissingExtraWarning: If, on this class, octets come without
                ``version`` and |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        if cls is not SNMP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(SNMP)
        version = kwargs.get('version')
        if version is None:
            if isinstance(file, bytes):
                head = file if length is None else file[:length]
            else:
                offset = file.tell()
                head = file.read(length)
                file.seek(offset)
            version = cls._version_of(head)
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _version_of(data: 'bytes') -> 'int':
        """The ``version`` the message ``data`` opens with.

        Its ``SEQUENCE`` tag and length, then the tag, length and contents of its
        first component, are read with |pycrate|_'s BER codec; nothing after them is.

        Args:
            data: The message's octets.

        Returns:
            The version, which :meth:`_member_of_version` then checks.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or ``data`` does not
                open with a ``SEQUENCE`` whose first component is an ``INTEGER``.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        _, codec, charpy, _ = load_pycrate('decoding')
        char = charpy(data)
        try:
            outer = codec.decode_tag(char)
            codec.decode_len(char)
            first = codec.decode_tag(char)
            size = codec.decode_len(char)
            if outer != (0, 1, 16) or first != (0, 0, 2) or size <= 0:
                raise ProtocolError('SNMP: no version: the message does not open with '
                                    'a SEQUENCE whose first component is an INTEGER')
            return char.get_int(8 * size)
        except ProtocolError:
            raise
        except Exception as error:
            # NOTE: ``Exception``, as pycrate raises from its own hierarchies (``CharpyErr``,
            # ``ASN1BERDecodeErr``) where the octets end first, none a pcapkit exception.
            raise ProtocolError(f'SNMP: no version: {error}') from error

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[SNMP]':
        """The member that reads a ``version`` of the message.

        Args:
            version: Version of SNMP.

        Returns:
            :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` for ``0``,
            :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` for
            ``1`` and :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`
            for ``3``.

        Raises:
            ProtocolError: For any other ``version``, or one that is no :obj:`int`, as
                a :obj:`bool` or a :obj:`float` is even where it equals one; ``2`` is
                the SNMPv2u and SNMPv2* of :rfc:`1909` and :rfc:`1910`, which are
                experimental and not implemented.

        """
        if isinstance(version, int) and not isinstance(version, bool):
            for number, member in _MEMBERS:
                if version == number:
                    return member.klass
        raise ProtocolError(f'SNMP: invalid version: {version!r}')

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
        if cls is not SNMP:
            return cls
        version = fields.get('version')
        if version is None:
            raise ProtocolError('SNMP: no version to build with; pass version=0 or version=1 or version=3')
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
    def _mimic(site: 'str') -> 'Optional[Literal["accept", "refuse"]]':  # pylint: disable=unused-argument
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names; each member that checks one has its own.

        Args:
            site: The rule broken.

        Returns:
            :obj:`None`, as unset.

        """
        return None

    def _make_string(self, value: 'Any', name: 'str') -> 'bytes':
        """Check an OCTET STRING given to :meth:`make`.

        Args:
            value: The value, :class:`bytes`, or a :obj:`str` encoded as UTF-8.
            name: Its field, for the error message.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``value`` is neither.

        """
        if isinstance(value, str):
            return value.encode('utf-8')
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        raise ProtocolError(f'{type(self).__name__}: invalid {name}: {value!r}')

    @staticmethod
    def _read_enum(value: 'int', namespace: 'Type[EnumRegistry]') -> 'Any':
        """Read an ``INTEGER`` field its enumeration names.

        Args:
            value: The value.
            namespace: Its enumeration, which holds no negative value and none past
                ``0x7FFFFFFF``.

        Returns:
            Its member, or ``value`` itself outside the enumeration, as an
            ``INTEGER`` holds any value.

        """
        try:
            return namespace.get(value)
        except ValueError:
            return value

    def _make_enum(self, value: 'Any', namespace: 'Type[EnumRegistry]', name: 'str') -> 'Any':
        """Resolve an enumeration field given to :meth:`make`, a member or an :class:`int`.

        Args:
            value: The value.
            namespace: Its enumeration.
            name: Its field, for the error message.

        Returns:
            The member.

        Raises:
            ProtocolError: If ``value`` is not an :class:`int`, a name and a
                :obj:`bool` among them, or one ``namespace`` refuses.

        """
        code = self._make_integer(value, name)
        try:
            return namespace.get(code)
        except ValueError:
            raise ProtocolError(f'{type(self).__name__}: invalid {name}: {value!r}') from None

    def _make_integer(self, value: 'Any', name: 'str') -> 'int':
        """Check an INTEGER given to :meth:`make`, which BER bounds no further.

        Args:
            value: The value.
            name: Its field, for the error message.

        Returns:
            ``value``, as a plain :class:`int`.

        Raises:
            ProtocolError: If ``value`` is not an :class:`int`, or is a :obj:`bool`.

        """
        if not isinstance(value, int) or isinstance(value, bool):
            raise ProtocolError(f'{type(self).__name__}: invalid {name}: {value!r}')
        return int(value)

    def _make_oid(self, value: 'Any', name: 'str') -> 'tuple[int, ...]':
        """Check an OBJECT IDENTIFIER given to :meth:`make`, as its arcs.

        Args:
            value: The arcs.
            name: Its field, for the error message.

        Returns:
            ``value``, as a :class:`tuple`.

        Raises:
            ProtocolError: If ``value`` is not an iterable of non-negative
                :class:`int` arcs, a :obj:`bool` among them, or its first two arcs
                are no pair BER encodes: two or more arcs, the first 0, 1 or 2, and
                the second under 40 beneath 0 or 1 (ITU-T X.690, section 8.19.4).

        """
        if (isinstance(value, collections.abc.Iterable) and not isinstance(value, (str, bytes))):
            arcs = tuple(value)
            if (all(isinstance(arc, int) and not isinstance(arc, bool) and arc >= 0 for arc in arcs)
                    and len(arcs) >= 2 and arcs[0] <= 2 and (arcs[0] == 2 or arcs[1] < 40)):
                return tuple(int(arc) for arc in arcs)
        raise ProtocolError(f'{type(self).__name__}: invalid {name}: {value!r}')

    def _read_components(self, tlv: 'list[Any]', count: 'Optional[int]', name: 'str') -> 'list[list[Any]]':
        """The components of a ``SEQUENCE``'s TLV, but an indefinite length's end-of-contents.

        Args:
            tlv: The TLV, as ``ASN1CodecBER.decode_all`` of |pycrate|_ lays it out:
                class, constructed bit, tag, length (``-1`` where indefinite),
                components or value bounds, offset.
            count: The components it must hold; :obj:`None` for any.
            name: Its type, for the error message.

        Returns:
            Its components.

        Raises:
            ProtocolError: If it holds other than ``count``.

        """
        parts = [part for part in tlv[4] if part[:4] != [0, 0, 0, 0]]
        if count is not None and len(parts) != count:
            raise ProtocolError(f'{type(self).__name__}: invalid {name}: {len(parts)} components, not {count}')
        return parts

    @staticmethod
    def _read_address(octets: 'bytes') -> 'ipaddress.IPv4Address | bytes':
        """Read an IpAddress.

        Args:
            octets: Its octets.

        Returns:
            The address, or ``octets`` where they are not four.

        """
        if len(octets) == SNMP_ADDRESS_LENGTH:
            return ipaddress.IPv4Address(octets)
        return bytes(octets)

    def _make_address(self, value: 'Any', name: 'str') -> 'bytes':
        """Make an IpAddress, as :meth:`make` takes it.

        Args:
            value: An :class:`~ipaddress.IPv4Address`, its :obj:`str`, or its octets,
                written as given.
            name: Its field, for the error message.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``value`` is none of those.

        """
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        if isinstance(value, (str, ipaddress.IPv4Address)):
            try:
                return ipaddress.IPv4Address(value).packed
            except ValueError:
                pass
        raise ProtocolError(f'{type(self).__name__}: invalid {name}: {value!r}')

    def _check_encoding(self, tlvs: 'Iterable[list[Any]]', leaves: 'list[list[Any]]') -> 'None':
        """Report an indefinite length, or a simple type of the constructed form, in
        a message of SNMPv2c or SNMPv3 (:rfc:`3417#section-8`).

        Args:
            tlvs: The TLVs to search for an indefinite length, as for
                :meth:`_read_components`.
            leaves: The TLVs of their simple types.

        """
        pending, indefinite = list(tlvs), False
        while pending and not indefinite:
            node = pending.pop()
            indefinite = node[3] == -1
            if isinstance(node[4], list):
                pending.extend(node[4])
        if indefinite:
            nonconforming(f'{type(self).__name__}: invalid encoding: an indefinite length, where only '
                          'the definite form is used', mimic=self._mimic('definite'))
        if any(leaf[1] for leaf in leaves):
            nonconforming(f'{type(self).__name__}: invalid encoding: a constructed encoding of a simple '
                          'type, where only the primitive form is used', mimic=self._mimic('primitive'))

    def _read_pdu(self, choice: 'tuple[str, dict[str, Any]]', tag: 'int') -> 'Data_PDU | Data_BulkPDU':
        """Read a ``PDUs`` alternative (:rfc:`3416#section-3`).

        Args:
            choice: The alternative, as |pycrate|_ decodes it.
            tag: Its context-specific tag.

        Returns:
            Its data model.

        """
        alternative, body = choice
        type_ = Enum_PDUType.get(tag)
        bindings = tuple(Data_VarBind(name=tuple(item['name']), value=self._read_value(item['valueType']))
                         for item in body['variable-bindings'])
        if alternative == 'get-bulk-request':
            return Data_BulkPDU(
                type=type_,
                request_id=body['request-id'],
                non_repeaters=body['non-repeaters'],
                max_repetitions=body['max-repetitions'],
                variable_bindings=bindings,
            )
        return Data_PDU(
            type=type_,
            request_id=body['request-id'],
            error_status=self._read_enum(body['error-status'], Enum_ErrorStatus),
            error_index=body['error-index'],
            variable_bindings=bindings,
        )

    def _make_pdu(self, pdus: 'Any', type_: 'Any', given: 'dict[str, Any]',
                  bindings: 'Iterable[Any]') -> 'tuple[str, dict[str, Any]]':
        """Make a ``PDUs`` alternative, as the members' ``make()`` takes it.

        Args:
            pdus: The ``PDUs`` ``CHOICE`` of the private copy it is encoded with.
            type_: PDU type, a member of
                :class:`~pcapkit.const.snmpv2.pdu_type.PDUType` or an :class:`int`.
            given: The PDU keywords ``make()`` was given, :obj:`None` where not.
            bindings: variable-bindings.

        Returns:
            The alternative, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If ``type_`` names no PDU of :rfc:`3416`, a keyword is
                not its PDU's, or a value does not fit its field.

        """
        name = type(self).__name__
        type_ = self._make_enum(type_, Enum_PDUType, 'PDU type')
        tags = pdus._cont_tags  # pylint: disable=protected-access
        if (2, int(type_)) not in tags:
            raise ProtocolError(f'{name}: invalid PDU type: {int(type_)}, which RFC 3416 does not define')
        bulk = type_ == Enum_PDUType.GetBulkRequest_PDU
        names = SNMP_BULK_FIELDS if bulk else SNMP_PDU_FIELDS
        for field, value in given.items():
            if value is not None and field not in names:
                raise ProtocolError(f'{name}: {field} is not a field of a {type_.name}')
        # NOTE: Every field but variable-bindings is an INTEGER, 0 where not given.
        number = {field: (0 if value is None else value) for field, value in given.items()}
        body = {
            'request-id': self._make_integer(number['request_id'], 'request-id'),
        }  # type: dict[str, Any]
        if bulk:
            body['non-repeaters'] = self._make_integer(number['non_repeaters'], 'non-repeaters')
            body['max-repetitions'] = self._make_integer(number['max_repetitions'], 'max-repetitions')
        else:
            body['error-status'] = self._make_integer(number['error_status'], 'error-status')
            body['error-index'] = self._make_integer(number['error_index'], 'error-index')
        body['variable-bindings'] = self._make_varbinds(bindings)
        return tags[(2, int(type_))], body

    def _read_pdu_layout(self, pdu: 'list[Any]') -> 'list[list[Any]]':
        """Check that each ``SEQUENCE`` of a PDU holds the components :rfc:`3416` gives it.

        Args:
            pdu: The PDU's TLV, as for :meth:`_read_components`.

        Returns:
            The TLVs of its simple types, in order.

        Raises:
            ProtocolError: If a ``SEQUENCE`` holds more components, which |pycrate|_
                reads one of past, or fewer.

        """
        fields = self._read_components(pdu, 4, 'PDU')
        leaves = fields[:-1]
        for binding in self._read_components(fields[-1], None, 'variable-bindings'):
            leaves.extend(self._read_components(binding, 2, 'VarBind'))
        return leaves

    def _check_pdu(self, pdu: 'Data_PDU | Data_BulkPDU', contents: 'list[bytes]') -> 'None':
        """Report a PDU field breaking a value rule of :rfc:`3416`.

        Args:
            pdu: The PDU.
            contents: The content octets of its simple types, as
                :meth:`_read_pdu_layout` orders them.

        """
        if isinstance(pdu, Data_BulkPDU):
            self._check_range(pdu.request_id, 'request-id', SNMP_INT32_MIN, SNMP_INT32_MAX, 'bound')
            self._check_range(pdu.non_repeaters, 'non-repeaters', 0, SNMP_MAX_BINDINGS, 'bound')
            self._check_range(pdu.max_repetitions, 'max-repetitions', 0, SNMP_MAX_BINDINGS, 'bound')
        else:
            self._check_range(pdu.request_id, 'request-id', SNMP_INT32_MIN, SNMP_INT32_MAX,
                              self._integer_site(contents[0]))
            self._check_range(pdu.error_index, 'error-index', 0, SNMP_MAX_BINDINGS,
                              self._integer_site(contents[2]))
        for binding, octets in zip(pdu.variable_bindings, contents[4::2]):
            self._check_oid(binding.name, 'ObjectName', named=True)
            self._check_value(binding.value, octets)

    def _check_value(self, value: 'Data_Value', octets: 'bytes') -> 'None':
        """Report a variable binding's value breaking its type's range or size
        (:rfc:`3416#section-3`, :rfc:`3416#section-4.1`).

        Args:
            value: The value.
            octets: Its content octets, for the mimic site.

        """
        syntax, content = value.syntax, value.value
        kind = SNMP_VALUE_TYPES[syntax]
        if syntax == ValueType.INTEGER:
            self._check_range(cast('int', content), kind, SNMP_INT32_MIN, SNMP_INT32_MAX, 'integer32')
        elif syntax in (ValueType.COUNTER, ValueType.TICKS, ValueType.UNSIGNED):
            self._check_range(cast('int', content), kind, 0, SNMP_UINT32_MAX,
                              self._range_site(octets, signed=syntax == ValueType.UNSIGNED))
        elif syntax == ValueType.BIG_COUNTER:
            self._check_range(cast('int', content), kind, 0, SNMP_UINT64_MAX,
                              self._range_site(octets, signed=False))
        elif syntax == ValueType.STRING and len(cast('bytes', content)) > SNMP_STRING_MAX:
            nonconforming(f'{type(self).__name__}: invalid {kind}: {len(cast("bytes", content))} '
                          f'octets, past {SNMP_STRING_MAX}', mimic=self._mimic('string'))
        elif syntax == ValueType.ADDRESS and isinstance(content, bytes):
            nonconforming(f'{type(self).__name__}: invalid {kind}: {len(content)} octet(s), not '
                          f'{SNMP_ADDRESS_LENGTH}', mimic=self._mimic('address'))
        elif syntax == ValueType.OBJECT:
            self._check_oid(cast('tuple[int, ...]', content), kind, named=False)

    def _check_range(self, value: 'int', name: 'str', low: 'int', high: 'int', site: 'str') -> 'None':
        """Report an INTEGER outside its range.

        Args:
            value: The value.
            name: Its field, for the message.
            low: Its least value.
            high: Its greatest value.
            site: Its mimic site.

        """
        if not low <= value <= high:
            nonconforming(f'{type(self).__name__}: invalid {name}: {value}, past {low} to {high}',
                          mimic=self._mimic(site))

    def _check_oid(self, arcs: 'tuple[int, ...]', name: 'str', *, named: 'bool') -> 'None':
        """Report an OBJECT IDENTIFIER of more than 128 sub-identifiers, or one past
        ``2**32-1`` (:rfc:`3416#section-4.1`).

        Args:
            arcs: Its arcs.
            name: Its field, for the message.
            named: Whether it is a variable binding's name, which Wireshark flags a
                sub-identifier past ``2**32-1`` of.

        """
        large = [arc for arc in arcs if arc > SNMP_UINT32_MAX]
        if large:
            nonconforming(f'{type(self).__name__}: invalid {name}: sub-identifier {large[0]}, past '
                          f'{SNMP_UINT32_MAX}', mimic=self._mimic('oid_name' if named else 'oid'))
        elif len(arcs) > SNMP_OID_ARCS:
            nonconforming(f'{type(self).__name__}: invalid {name}: {len(arcs)} sub-identifiers, past '
                          f'{SNMP_OID_ARCS}', mimic=self._mimic('oid'))

    @staticmethod
    def _integer_site(octets: 'bytes') -> 'str':
        """The mimic site of a PDU's request-id or error-index, by the octets
        Wireshark reads: ``'integer'`` where it reads them, up to
        :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC_INT64`, or one
        more, a leading zero; ``'integer_long'`` past that, which it flags."""
        fits = len(octets) <= SNMP_MIMIC_INT64 or (len(octets) == SNMP_MIMIC_INT64 + 1 and octets[0] == 0)
        return 'integer' if fits else 'integer_long'

    @staticmethod
    def _range_site(octets: 'bytes', *, signed: 'bool') -> 'str':
        """The mimic site of a Counter32, TimeTicks, Counter64 or Unsigned32, by the
        octets Wireshark reads.

        Args:
            octets: Its content octets.
            signed: Whether Wireshark reads it into a signed 64-bit field, as it
                does an Unsigned32, the tag of Gauge32.

        Returns:
            ``'range'`` where Wireshark decodes it, in up to
            :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC_INT64`
            octets, or one more, a leading zero, unsigned; ``'range_long'``
            otherwise.

        """
        if len(octets) <= SNMP_MIMIC_INT64 or (not signed and len(octets) == SNMP_MIMIC_INT64 + 1
                                               and octets[0] == 0):
            return 'range'
        return 'range_long'

    def _read_value(self, choice: 'tuple[str, Any]') -> 'Data_Value':
        """Read a variable binding's value.

        Args:
            choice: Its ``CHOICE`` alternative, as |pycrate|_ decodes it.

        Returns:
            Its data model.

        """
        alternative, content = choice
        if alternative == 'value':
            _, (alternative, content) = content
        syntax = ValueType(alternative)
        if syntax in SNMP_NULL_SYNTAX:
            content = None
        elif syntax == ValueType.ADDRESS:
            content = self._read_address(content)
        elif syntax == ValueType.OBJECT:
            content = tuple(content)
        return Data_Value(syntax=syntax, value=content)

    def _make_varbinds(self, bindings: 'Iterable[Any]') -> 'list[dict[str, Any]]':
        """Make variable-bindings, as the members' ``make()`` takes them.

        Args:
            bindings: Each a :class:`~pcapkit.protocols.application.snmp.data.VarBind`,
                a mapping of its keys, or a ``(name, value)`` pair whose value is a
                :class:`~pcapkit.protocols.application.snmp.data.Value`, a mapping of
                its keys, or a ``(syntax, value)`` pair.

        Returns:
            The ``VarBindList``, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If one is none of those forms, or a value does not fit
                its syntax.

        """
        name = type(self).__name__
        if not isinstance(bindings, collections.abc.Iterable) or isinstance(bindings, (str, bytes)):
            raise ProtocolError(f'{name}: invalid variable-bindings: {bindings!r}')
        items = []
        for binding in bindings:
            if isinstance(binding, collections.abc.Mapping):
                oid, value = binding.get('name'), binding.get('value')
            elif isinstance(binding, tuple) and len(binding) == 2:
                oid, value = binding
            else:
                raise ProtocolError(f'{name}: invalid VarBind: {binding!r}')
            items.append({'name': self._make_oid(oid, 'ObjectName'), 'valueType': self._make_value(value)})
        return items

    def _make_value(self, value: 'Any') -> 'tuple[str, Any]':
        """Make a variable binding's value.

        Args:
            value: A :class:`~pcapkit.protocols.application.snmp.data.Value`, a
                mapping of its keys, or a ``(syntax, value)`` pair, the syntax a
                :class:`ValueType` or its value.

        Returns:
            Its ``CHOICE`` alternative, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If ``value`` is none of those, or does not fit its syntax.

        """
        name = type(self).__name__
        if isinstance(value, collections.abc.Mapping):
            syntax, content = value.get('syntax'), value.get('value')
        elif isinstance(value, tuple) and len(value) == 2:
            syntax, content = value
        else:
            raise ProtocolError(f'{name}: invalid value: {value!r}')
        try:
            syntax = ValueType(syntax)
        except ValueError:
            raise ProtocolError(f'{name}: invalid value: {syntax!r}') from None

        kind = SNMP_VALUE_TYPES[syntax]
        if syntax in SNMP_NULL_SYNTAX:
            if content is not None:
                raise ProtocolError(f'{name}: invalid {syntax.value}: {content!r}')
            return syntax.value, 0
        if syntax == ValueType.ADDRESS:
            content = self._make_address(content, kind)
        elif syntax == ValueType.OBJECT:
            content = self._make_oid(content, kind)
        elif syntax in (ValueType.STRING, ValueType.ARBITRARY):
            content = self._make_string(content, kind)
        else:
            content = self._make_integer(content, kind)
        branch = 'simple' if syntax in SNMP_SIMPLE_SYNTAX else 'application-wide'
        return 'value', (branch, (syntax.value, content))
