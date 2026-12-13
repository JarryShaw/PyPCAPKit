# -*- coding: utf-8 -*-
"""NTP - Network Time Protocol
=================================

.. module:: pcapkit.protocols.application.ntp.protocol

:mod:`pcapkit.protocols.application.ntp.protocol` holds
:class:`~pcapkit.protocols.application.ntp.protocol.NTP`, the abstract base of the
Network Time Protocol (NTP) family at UDP port 123 (:rfc:`5905#section-7.2`). Each
message opens with the same octet, of the Leap Indicator, the Version Number and the
Mode, and the Mode names its member:

.. list-table::
   :header-rows: 1

   * - Mode
     - Message
     - Class
     - Specification
   * - 6
     - NTP control message
     - :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
     - :rfc:`9327`
   * - 0 to 5
     - NTP message, of NTPv2, NTPv3 or NTPv4
     - :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - :rfc:`1119`, :rfc:`1305`, :rfc:`5905`, and the extension fields of
       :rfc:`7822`

Mode 7, reserved for private use, has no member.

.. versionadded:: 1.11.0

"""
from typing import TYPE_CHECKING, Generic, cast

from pcapkit.const.ntp.mode import Mode as Enum_Mode
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ntp.const import (NTP_CONTROL_MODE, NTP_MIMIC_ACCEPT,
                                                     NTP_PRIVATE_MODE, NTP_VERSIONS)
from pcapkit.protocols.protocol import _PT, _ST, _nothing_to_parse
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Optional, Type

    from typing_extensions import Literal, Self

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.sentinels import NoValueType

__all__ = ['NTP']

#: The UDP port registry :meth:`NTP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')

#: tuple[ModuleDescriptor[NTP], ModuleDescriptor[NTP]]: The NTP message and NTP
#: control message members, resolved in :meth:`NTP._member_of_mode` and
#: :meth:`NTP.from_data` rather than imported, so that their first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_MEMBERS = (
    ModuleDescriptor('pcapkit.protocols.application.ntp_message.protocol', 'NTPMessage'),
    ModuleDescriptor('pcapkit.protocols.application.ntp_control.protocol', 'NTPControl'),
)  # type: tuple[ModuleDescriptor[NTP], ModuleDescriptor[NTP]]

#: tuple[ModuleDescriptor[Any], ModuleDescriptor[Any]]: The members' data models,
#: by which :meth:`NTP.from_data` picks the member, in the order of :data:`_MEMBERS`.
_DATA = (
    ModuleDescriptor('pcapkit.protocols.application.ntp_message.data', 'NTPMessage'),
    ModuleDescriptor('pcapkit.protocols.application.ntp_control.data', 'NTPControl'),
)  # type: tuple[ModuleDescriptor[Any], ModuleDescriptor[Any]]


class NTP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """This class implements the Network Time Protocol family.

    - NTP message (:class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`)
      [:rfc:`5905`, :rfc:`1305`, :rfc:`1119`]
    - NTP control message
      (:class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`) [:rfc:`9327`]

    It is abstract, as :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
    is, and takes the same shape (:ref:`protocol-family-dispatch`): octets give
    the member the Mode in the low three bits of their first octet names,
    :meth:`from_data` the member whose data model it is given, and fields are
    refused, as no field picks a member (:issue:`2574`), so each member builds
    itself. Mode 7, reserved for private use, has no member, so a message of it is
    refused here and kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw` on
    UDP port 123. See :meth:`__new__`.

    Note:
        The subpackage does not track the dispatch tier. The family is dispatched
        from :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
        at port 123; it synchronises a host's clock rather than relaying its
        packets, so it is a *user* of the stack, as :rfc:`1122#section-1.1.3`
        places such services.

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    #: NOTE: On the base, as DHCP's is, so a consumer finds ``ntp`` whichever
    #: member read the message.
    @property
    def info_name(self) -> 'Literal["ntp"]':
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'ntp'

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["NTP"], Literal["NTPControl"]]':
        """Index ID of the protocol.

        :rfc:`5905` names its protocol plain ``NTP``, so the family's own name
        doubles as the canonical name of
        :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`, the
        shape :meth:`DHCP.id <pcapkit.protocols.application.dhcp.protocol.DHCP.id>`
        takes.

        Returns:
            Index ID of the protocol, the family name and the control message's;
            each member narrows it to its own.

        """
        return ('NTP', 'NTPControl')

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
                :obj:`dict` is refused, since no key picks the member.

        """
        if cls is not NTP:
            return super().from_data(data, **kwargs)
        for member, model in zip(_MEMBERS, _DATA):
            if isinstance(data, model.klass):
                return cast('Self', member.klass.from_data(data, **kwargs))
        raise ProtocolError('NTP: invalid data: must be an NTPMessage or NTPControl data model')

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.ntp <pcapkit.const.reg.apptype.udp.UDP.ntp>`,
            UDP port 123, which every member inherits and
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.ntp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'NTP':
        """Create the member a parse of this class describes.

        Octets give the member the Mode in the low three bits of their first octet
        names, whose ``__init__`` then runs with the same arguments; fields are
        refused, as no field names a member. A subclass of this class is created as
        itself.

        Args:
            file: Source packet stream, read here without being consumed;
                omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: On this class, if fields are given, or if the octets
                are empty or of Mode 7.

        """
        if cls is not NTP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)  # pragma: no cover
        file = cast('Optional[IO[bytes] | bytes]', file)
        if file is None:
            raise _nothing_to_parse(NTP)
        if isinstance(file, bytes):
            head = file[:1]
        else:
            offset = file.tell()
            head = file.read(1)
            file.seek(offset)
        if not head:
            raise ProtocolError('NTP: no mode in an empty packet')
        member = cls._member_of_mode(head[0] & 0b111)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _member_of_mode(mode: 'int') -> 'Type[NTP]':
        """The member the Mode of a message names.

        Args:
            mode: Mode, the low three bits of the message's first octet.

        Returns:
            :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
            for Mode 6, and
            :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
            for Modes 0 to 5.

        Raises:
            ProtocolError: If ``mode`` is 7.

        """
        if mode == NTP_PRIVATE_MODE:
            raise ProtocolError(f'NTP: unsupported mode: {mode}, reserved for private use')
        return _MEMBERS[1].klass if mode == NTP_CONTROL_MODE else _MEMBERS[0].klass

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The class :meth:`from_fields` and a call given no file construct.

        Args:
            fields: Construction keywords.

        Returns:
            The class itself, which must be a member.

        Raises:
            ProtocolError: On this class, since no field names the member.

        """
        if cls is NTP:
            raise ProtocolError('NTP: no member to build with; build NTPMessage or NTPControl')
        return cls

    def _read_version(self, version: 'int') -> 'None':
        """Check a Version Number read, which names the layout of what follows.

        Args:
            version: The Version Number.

        Raises:
            ProtocolError: If it is not 2, 3 or 4: NTPv1 (:rfc:`1059`) names other
                fields at octets 4 to 11 and reserves the Mode bits.

        """
        if version not in NTP_VERSIONS:
            raise ProtocolError(f'{self.alias}: unsupported version: {version}')

    def _make_version(self, version: 'int') -> 'int':
        """Make a Version Number.

        Args:
            version: The Version Number.

        Returns:
            Its three bits.

        Raises:
            ProtocolError: If it is not 2, 3 or 4.

        """
        made = self._make_uint(version, bits=3, name='version', alias=self.alias)
        self._read_version(made)
        return made

    def _make_mode(self, mode: 'Enum_Mode | int') -> 'int':
        """Make a Mode, which the member's ``read()`` checks it takes.

        Args:
            mode: The Mode, or its :obj:`int`.

        Returns:
            Its three bits.

        """
        return int(self._make_index(mode, Enum_Mode, bits=3, name='mode', alias=self.alias))

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a value breaking a rule.

        Args:
            site: The rule broken: ``'mode'``, ``'reference_id'``,
                ``'extension_short'``, ``'extension_unaligned'`` or
                ``'control'``, as :data:`~pcapkit.protocols.application.ntp.const.NTP_MIMIC_ACCEPT`
                keys them.

        Returns:
            ``'accept'`` where the engine reads and builds the value silently;
            :obj:`None` where it flags the value, or has no layout for it.

        """
        return 'accept' if config.MIMIC in NTP_MIMIC_ACCEPT[site] else None

    def _read_mac(self, trailer: 'bytes') -> 'tuple[tuple[str, Any], ...]':
        """Read a MAC or an authenticator, a Key Identifier and a Message Digest.

        Args:
            trailer: Its octets, empty where there is none.

        Returns:
            Its keys and values, none where there is none.

        Raises:
            ProtocolError: If it is shorter than the Key Identifier.

        """
        if not trailer:
            return ()
        if len(trailer) < 4:
            raise ProtocolError(f'{self.alias}: invalid MAC: {len(trailer)} octet(s), '
                                'short of the 4-octet Key Identifier')
        return (('key_id', int.from_bytes(trailer[:4], 'big')), ('digest', trailer[4:]))

    def _make_mac(self, key_id: 'Optional[int]', digest: 'Optional[bytes]') -> 'bytes':
        """Make a MAC or an authenticator.

        Args:
            key_id: Key Identifier; no MAC for :data:`None`.
            digest: Message Digest, empty for :data:`None`.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``digest`` is given without ``key_id``, or a value
                does not fit its field.

        """
        if key_id is None:
            if digest is not None:
                raise ProtocolError(f'{self.alias}: digest given, but no key_id')
            return b''
        key = self._make_uint(key_id, bits=32, name='key ID', alias=self.alias)
        return key.to_bytes(4, 'big') + self._make_bytes(b'' if digest is None else digest, name='digest')

    def _make_bytes(self, value: 'Any', *, name: 'str') -> 'bytes':
        """Check that ``value`` is octets, of any length.

        Args:
            value: The value given; no octets for :data:`None`.
            name: Name of the field, for the error message.

        Returns:
            ``value`` as :class:`bytes`.

        Raises:
            ProtocolError: If ``value`` is not :class:`bytes` or :class:`bytearray`.

        """
        if value is None:
            return b''
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        return bytes(value)
