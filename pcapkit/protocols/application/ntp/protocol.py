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
from typing import TYPE_CHECKING, Generic

from pcapkit.const.ntp.mode import Mode as Enum_Mode
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ntp.const import (NTP_CONTROL_MODE, NTP_MIMIC_ACCEPT,
                                                     NTP_PRIVATE_MODE, NTP_VERSIONS)
from pcapkit.protocols.family import VersionedBase
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Optional, Type

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP

__all__ = ['NTP']

#: The UDP port registry :meth:`NTP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')

#: tuple[ModuleDescriptor[NTP], ModuleDescriptor[NTP]]: The NTP message and NTP
#: control message members, resolved on first use rather than imported, so that
#: their first import holds :data:`~pcapkit.utilities.importlib.import_lock`
#: (:issue:`2771`); ``from_data`` tries their data models in this order.
_MEMBERS = (
    ModuleDescriptor('pcapkit.protocols.application.ntp_message.protocol', 'NTPMessage'),
    ModuleDescriptor('pcapkit.protocols.application.ntp_control.protocol', 'NTPControl'),
)  # type: tuple[ModuleDescriptor[NTP], ModuleDescriptor[NTP]]


class NTP(VersionedBase[_PT, _ST], Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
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

    .. versionchanged:: 1.13.0

       A stream that cannot seek is read once to pick the member, which parses
       those octets, rather than raising :exc:`OSError` (:issue:`4072`).

    """

    __members__ = _MEMBERS
    #: The first octet, whose low three bits are the Mode.
    __version_head__ = 1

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
    # Utilities.
    ##########################################################################

    @classmethod
    def _member_of_octets(cls, head: 'bytes', context: 'Any') -> 'Type[NTP]':  # pylint: disable=unused-argument
        """The member the Mode of a message opening with ``head`` names.

        Args:
            head: The message's first octet, whose low three bits are the Mode.
            context: The ``context`` of the parse, which NTP does not read.

        Returns:
            The member :meth:`_member_of_mode` gives.

        Raises:
            ProtocolError: If the Mode is 7.

        """
        return cls._member_of_mode(head[0] & 0b111)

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
