# -*- coding: utf-8 -*-
"""SNMP - Simple Network Management Protocol
===============================================

.. module:: pcapkit.protocols.application.snmp.protocol

:mod:`pcapkit.protocols.application.snmp.protocol` holds
:class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, the abstract base of the
Simple Network Management Protocol (SNMP) family [*]_ at UDP ports 161 and 162
(:rfc:`1157#section-4`), and :func:`load_pycrate`, which loads the ASN.1 decoder
its members use. Each version is a member of its own, by the ``version`` field
that opens every message:

.. list-table::
   :header-rows: 1

   * - ``version``
     - Class
     - Specification
   * - 0
     - :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`
     - :rfc:`1157`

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

Unimplemented Members
---------------------

**SNMPv2c** (``version`` 1, :rfc:`1901`, with the PDUs of :rfc:`3416` and the
transport mappings of :rfc:`3417`) and **SNMPv3** (``version`` 3, :rfc:`3412`, with
the User-based Security Model of :rfc:`3414`) are not implemented: |pycrate|_ 0.8.1
ships the ASN.1 modules of :rfc:`1155` and :rfc:`1157` alone, at
``pycrate_asn1dir/SNMP.py``, and :issue:`3106` rules out a BER decoder of this
package's own. Their messages are refused, as for any version no member reads. An
SNMPv3 message whose ``scopedPDU`` is encrypted (:rfc:`3414#section-1.6`) would stay
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` even once SNMPv3 is a member, as no
key is known to decrypt it.

.. [*] https://en.wikipedia.org/wiki/Simple_Network_Management_Protocol

.. versionadded:: 1.12.0

"""
import threading
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import warn_missing_extra

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['SNMP', 'load_pycrate']

#: Each version and the member that reads it, resolved in
#: :meth:`SNMP._member_of_version` rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`). SNMPv2c joins it
#: at ``1`` and SNMPv3 at ``3``.
_MEMBERS: 'tuple[tuple[int, ModuleDescriptor[SNMP]], ...]' = (
    (0, ModuleDescriptor('pcapkit.protocols.application.snmpv1.protocol', 'SNMPv1')),
)

#: The UDP port registry :meth:`SNMP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')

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
        ``pycrate_asn1rt.codecs.ASN1CodecBER`` and the bit buffer
        ``pycrate_core.charpy.Charpy`` it reads from.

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
                except ImportError:
                    _PYCRATE = None
                else:
                    _PYCRATE = (module, ASN1CodecBER, Charpy)
    if _PYCRATE is None:
        warn_missing_extra('asn1', f'{action} SNMP needs the optional "pycrate" dependency, '
                                   'which is not installed')
        raise ProtocolError(f'SNMP: {action} needs the optional "pycrate" dependency, '
                            'which is not installed; pip install pypcapkit[asn1]')
    return _PYCRATE


class SNMP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements all protocols in the SNMP family.

    - Simple Network Management Protocol
      (:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`) [:rfc:`1157`]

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
        """Acronym of current protocol, its member's canonical name."""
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
    def id(cls) -> 'tuple[Literal["SNMP"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, the family name, which is also
            :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`'s
            canonical name, as :meth:`STP.id
            <pcapkit.protocols.application.stp.protocol.STP.id>` opens with STPv0's.

        """
        return ('SNMP',)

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
                     version: 'Optional[Literal[0]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[0]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[0]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of SNMP, ``0``: the member :meth:`__new__` picks,
                which must be this class's own.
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
        _, codec, charpy = load_pycrate('decoding')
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
            :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1` for ``0``.

        Raises:
            ProtocolError: For any other ``version``, or one that is no :obj:`int`, as
                a :obj:`bool` or a :obj:`float` is even where it equals one: ``1`` is
                SNMPv2c and ``3`` SNMPv3, not implemented.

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
            raise ProtocolError('SNMP: no version to build with; pass version=0')
        return cast('Type[Self]', cls._member_of_version(version))

    @classmethod
    def _check_version(cls, version: 'Any') -> 'None':
        """Check that a parse's ``version`` keyword is this class's own.

        Args:
            version: The ``version`` keyword.

        Raises:
            ProtocolError: If no member reads ``version``, or it is not this class's
                own: that of the member it is or derives from.

        """
        if not issubclass(cls, cls._member_of_version(version)):
            raise ProtocolError(f'{cls.__name__}: no version of its own to match version={version!r}')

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
