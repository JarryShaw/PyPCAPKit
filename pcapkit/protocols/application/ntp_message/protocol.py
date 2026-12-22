# -*- coding: utf-8 -*-
"""NTPMessage - Network Time Protocol
========================================

.. module:: pcapkit.protocols.application.ntp_message.protocol

:mod:`pcapkit.protocols.application.ntp_message.protocol` holds
:class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`, the
extractor for the NTP messages of NTPv2 (:rfc:`1119`), NTPv3 (:rfc:`1305`) and
NTPv4 (:rfc:`5905`), every Mode but 6 and 7, a member of the family
:class:`~pcapkit.protocols.application.ntp.protocol.NTP` gives. An NTP message is
laid out as below, and its extension fields and MAC, or its authenticator, follow
it.

.. table::

   ====== ===== ============================ ===========================
   Octets Bits  Name                         Description
   ====== ===== ============================ ===========================
   0          0 ``ntp.leap``                 Leap Indicator
   ------ ----- ---------------------------- ---------------------------
   0          2 ``ntp.version``              Version Number
   ------ ----- ---------------------------- ---------------------------
   0          5 ``ntp.mode``                 Mode
   ------ ----- ---------------------------- ---------------------------
   1          8 ``ntp.stratum``              Stratum
   ------ ----- ---------------------------- ---------------------------
   2         16 ``ntp.poll``                 Poll
   ------ ----- ---------------------------- ---------------------------
   3         24 ``ntp.precision``            Precision
   ------ ----- ---------------------------- ---------------------------
   4         32 ``ntp.root_delay``           Root Delay
   ------ ----- ---------------------------- ---------------------------
   8         64 ``ntp.root_dispersion``      Root Dispersion
   ------ ----- ---------------------------- ---------------------------
   12        96 ``ntp.reference_id``         Reference ID
   ------ ----- ---------------------------- ---------------------------
   16       128 ``ntp.reference_timestamp``  Reference Timestamp
   ------ ----- ---------------------------- ---------------------------
   24       192 ``ntp.origin_timestamp``     Origin Timestamp
   ------ ----- ---------------------------- ---------------------------
   32       256 ``ntp.receive_timestamp``    Receive Timestamp
   ------ ----- ---------------------------- ---------------------------
   40       320 ``ntp.transmit_timestamp``   Transmit Timestamp
   ====== ===== ============================ ===========================

.. versionadded:: 1.11.0

"""
import collections.abc
import ipaddress
from typing import TYPE_CHECKING

from pcapkit.const.ntp.extension_field import ExtensionField as Enum_ExtensionField
from pcapkit.const.ntp.kiss_code import KissCode as Enum_KissCode
from pcapkit.const.ntp.leap_indicator import LeapIndicator as Enum_LeapIndicator
from pcapkit.const.ntp.mode import Mode as Enum_Mode
from pcapkit.const.ntp.reference_id import ReferenceID as Enum_ReferenceID
from pcapkit.corekit.ntp_timestamp import NTPTimestamp
from pcapkit.protocols.application.ntp.const import (_NTP_MIMIC, NTP_CONTROL_MODE,
                                                     NTP_EXTENSION_MIN, NTP_HEADER_LENGTH,
                                                     NTP_MAC_MAX, NTP_PRIVATE_MODE,
                                                     NTP_SCAPY_DIGESTS, NTP_SCAPY_MAC,
                                                     NTP_WIRESHARK_MAC_MIN)
from pcapkit.protocols.application.ntp.protocol import NTP
from pcapkit.protocols.application.ntp_message.data import ExtensionField as Data_ExtensionField
from pcapkit.protocols.application.ntp_message.data import NTPMessage as Data_NTPMessage
from pcapkit.protocols.application.ntp_message.schema import NTPMessage as Schema_NTPMessage
from pcapkit.utilities import config
from pcapkit.utilities.conformance import engine_verdict, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, List, Mapping, Optional, Tuple, Union

    from typing_extensions import Literal

    from pcapkit.protocols.application.ntp_message.schema import Flags as Schema_Flags

    #: The octets of each extension field and of the MAC a message's trailer
    #: splits into, or why it splits into none.
    Split = Union[Tuple[List[bytes], bytes], str]

__all__ = ['NTPMessage']


class NTPMessage(NTP[Data_NTPMessage, Schema_NTPMessage],
                 data=Data_NTPMessage, schema=Schema_NTPMessage):
    """This class implements the NTP messages of the Network Time Protocol.

    The header is the same in each version it reads, NTPv2, NTPv3 and NTPv4
    (:rfc:`5905#section-7.3`, :rfc:`1305#appendix-D`), so one class reads them,
    and its :attr:`alias` names the version read, as ``NTPv4``. Each other Version
    Number names another layout, so it is refused, as Mode 6, a control message's,
    and Mode 7 are.

    The rest of the datagram follows the header:

    * in an NTPv4 message, extension fields while more than 24 octets remain,
      then a MAC, of a Key Identifier and a Message Digest, in the rest
      (:rfc:`7822#section-3`), four octets of zeros for a crypto-NAK
      (:rfc:`5905#section-9.2`);
    * in an NTPv2 or NTPv3 message, an authenticator of a Key Identifier and a
      digest (:rfc:`1305#appendix-C`).

    Nothing tells a MAC from an extension field but their lengths. A MAC of more
    than 24 octets, as a SHA-2 digest gives, is read as one more extension field:
    its Key Identifier as the Field Type and Length, the rest as a MAC under a
    wrong ``key_id``; or, where that Length is under 4 or runs past the datagram,
    the message is refused. :rfc:`7822#section-3` allows such a MAC after an
    extension field whose specification defines its algorithm and length (section
    7.5.1.1 of the update), and with none where client and server agree on it
    (section 7.5.1.3).

    The Reference ID is read by the Stratum (:rfc:`5905#section-7.3`,
    :rfc:`1305#section-3.2.1`): at stratum 1, or 0 before NTPv4, a reference
    identifier; at stratum 0 in NTPv4, a kiss code (:rfc:`5905#section-7.4`); at
    stratum 2 or more, an IPv4 address before NTPv4, and its four octets in NTPv4,
    which may hash an IPv6 address instead. Four zero octets are kept as such. Root
    Delay and Root Dispersion are signed before NTPv4 (:rfc:`1305#appendix-A`).

    A message that breaks one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it
    (:issue:`3234`); :data:`~pcapkit.utilities.config.MIMIC` swaps each for the
    engine it names, and the octets after the header for that engine's reading of
    them, as the Mimic Mode table of the NTP page says:

    * a Mode of 0, which is reserved (:rfc:`5905#section-7.3`);
    * a reference identifier or kiss code that is not left-justified,
      zero-padded ASCII, which is then kept as :class:`bytes`;
    * an extension field shorter than 16 octets, or not a multiple of four
      (:rfc:`7822#section-3`).

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Version :meth:`read` read, as ``'NTPv4'``; ``'NTP'`` until then.
    _alias = 'NTP'  # type: str
    #: Octets of the message :meth:`read` read, its header and what follows it.
    _length = NTP_HEADER_LENGTH  # type: int

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Network Time Protocol"]':
        """Name of current protocol."""
        return 'Network Time Protocol'

    @property
    def alias(self) -> 'str':
        """Acronym of current protocol, naming the version :meth:`read` read."""
        return self._alias

    @property
    def length(self) -> 'int':
        """Length of the message, its header and the octets after it."""
        return self._length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["NTP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name.

        """
        return ('NTP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_NTPMessage':  # pylint: disable=unused-argument
        """Read an NTP message.

        Structure of an NTP message header [:rfc:`5905#section-7.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |LI | VN  |Mode |    Stratum    |     Poll      |   Precision   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Root Delay                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Root Dispersion                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Reference ID                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           +                     Reference Timestamp (64)                  +
           +                     Origin Timestamp (64)                     +
           +                     Receive Timestamp (64)                    +
           +                     Transmit Timestamp (64)                   +
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version Number is not 2, 3 or 4, the Mode is 6
                or 7, or the message runs short of an extension field's Length or
                of a Key Identifier; or, on a construction, if it breaks a format
                or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule and field, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine reading
                it silently.

        """
        schema = self.__header__

        version, mode = schema.flags['vn'], schema.flags['mode']
        self._read_version(version)
        if mode == NTP_CONTROL_MODE:
            raise ProtocolError(f'{self.alias}: invalid format: Mode 6 makes it a control message')
        if mode == NTP_PRIVATE_MODE:
            raise ProtocolError(f'{self.alias}: unsupported mode: {mode}, reserved for private use')
        self._alias = f'NTPv{version}'
        if mode == Enum_Mode.Reserved_0:
            nonconforming(f'{self.alias}: invalid mode: 0, which is reserved', mimic=engine_verdict(_NTP_MIMIC, 'mode'))

        signed = version < 4
        ntp = Data_NTPMessage(
            leap=Enum_LeapIndicator.get(schema.flags['li']),
            version=version,
            mode=Enum_Mode.get(mode),
            stratum=schema.stratum,
            poll=self._read_sint(schema.poll, 8),
            precision=self._read_sint(schema.precision, 8),
            root_delay=self._read_short(schema.root_delay, signed=signed),
            root_dispersion=self._read_short(schema.root_dispersion, signed=signed),
            reference_id=self._read_reference_id(schema.reference_id, version=version, stratum=schema.stratum),
            reference_timestamp=self._read_timestamp(schema.reference_timestamp),
            origin_timestamp=self._read_timestamp(schema.origin_timestamp),
            receive_timestamp=self._read_timestamp(schema.receive_timestamp),
            transmit_timestamp=self._read_timestamp(schema.transmit_timestamp),
        )

        split = self._split_trailer(version, schema.trailer)
        if isinstance(split, str):
            raise ProtocolError(split)
        spans, mac = split
        if version == 4 or spans:
            ntp.__update__([('extension_fields', tuple(self._read_extension_field(span) for span in spans))])
        ntp.__update__(self._read_mac(mac))
        self._length = NTP_HEADER_LENGTH + len(schema.trailer)
        return ntp

    def make(self, *,
             leap: 'Enum_LeapIndicator | int' = Enum_LeapIndicator.No_Warning,
             version: 'int' = 4,
             mode: 'Enum_Mode | int' = Enum_Mode.Client,
             stratum: 'int' = 0,
             poll: 'int' = 0,
             precision: 'int' = 0,
             root_delay: 'float' = 0,
             root_dispersion: 'float' = 0,
             reference_id: 'Optional[Enum_ReferenceID | Enum_KissCode | str | ipaddress.IPv4Address | bytes]' = None,  # pylint: disable=line-too-long
             reference_timestamp: 'NTPTimestamp | Mapping[str, int] | int' = 0,
             origin_timestamp: 'NTPTimestamp | Mapping[str, int] | int' = 0,
             receive_timestamp: 'NTPTimestamp | Mapping[str, int] | int' = 0,
             transmit_timestamp: 'NTPTimestamp | Mapping[str, int] | int' = 0,
             extension_fields: 'Optional[Iterable[Data_ExtensionField | Mapping[str, Any]]]' = None,
             key_id: 'Optional[int]' = None,
             digest: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_NTPMessage':
        """Make (construct) packet data.

        Extension fields and a MAC are made only where the message reads them back
        as made, so a round trip stays byte-exact: the parse tells them apart by
        their lengths alone, as the class says. So, unless
        :data:`~pcapkit.utilities.config.MIMIC` names an engine splitting them
        otherwise, an NTPv4 MAC of more than 24 octets is refused, as the parse
        reads it as an extension field, though :rfc:`7822#section-3` allows one
        after an extension field whose specification defines it (section 7.5.1.1
        of the update), and with none where client and server agree on it (section
        7.5.1.3). So are a last extension field of fewer than 28 octets with no
        MAC, which the parse reads as a MAC, and one followed by a MAC the parse
        reads as one longer MAC. Where ``MIMIC`` is ``scapy``, the check refuses
        the splits Scapy 2.8.0 reads otherwise, though the RFC allows them: an
        extension field of 16 octets and a MAC of 20 or 24, or one of 28 octets
        with no MAC or a crypto-NAK.

        Args:
            leap: Leap Indicator.
            version: Version Number, 2, 3 or 4.
            mode: Mode, but 6 and 7.
            stratum: Stratum.
            poll: Poll, the log2 of seconds.
            precision: Precision, the log2 of seconds.
            root_delay: Root Delay, in seconds, a multiple of 2\\ :sup:`-16`.
            root_dispersion: Root Dispersion, in seconds, a multiple of
                2\\ :sup:`-16`.
            reference_id: Reference ID: a reference identifier or kiss code, or
                its text of one to four printable ASCII characters, an IPv4
                address, or its four octets; four zero octets by default.
            reference_timestamp: Reference Timestamp, a mapping of its keys, or
                its 64 bits.
            origin_timestamp: Origin Timestamp, likewise.
            receive_timestamp: Receive Timestamp, likewise.
            transmit_timestamp: Transmit Timestamp, likewise.
            extension_fields: Extension fields, of NTPv4 unless an engine reads
                them in any version, each a mapping of the keys of
                :class:`~pcapkit.protocols.application.ntp_message.data.ExtensionField`,
                its ``length`` four octets more than its ``value`` by default.
            key_id: Key Identifier of the MAC or authenticator, which is carried
                only with one.
            digest: Message Digest, empty by default.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not dissected, a value does not fit
                its field, or the extension fields and MAC would not read back as
                made. On a construction, :meth:`read` then refuses those breaking
                a format or value rule.

        """
        version_ = self._make_version(version)
        self._alias = f'NTPv{version_}'
        flags = {
            'li': int(self._make_index(leap, Enum_LeapIndicator, bits=2, name='leap indicator', alias=self.alias)),
            'vn': version_,
            'mode': self._make_mode(mode),
        }  # type: Schema_Flags
        if extension_fields is not None and version_ != 4 and config.MIMIC not in ('wireshark', 'scapy'):
            raise ProtocolError(f'{self.alias}: extension_fields given, but only an NTPv4 message carries them')
        extensions = self._make_extension_fields(extension_fields or ())
        mac = self._make_mac(key_id, digest)
        split = self._split_trailer(version_, b''.join(extensions) + mac)
        if split != (extensions, mac):
            raise ProtocolError(f'{self.alias}: invalid trailer: {len(extensions)} extension field(s) and a '
                                f'MAC of {len(mac)} octets, which would not read back as made')

        signed = version_ < 4
        return Schema_NTPMessage(
            flags=flags,
            stratum=self._make_uint(stratum, bits=8, name='stratum', alias=self.alias),
            poll=self._make_sint(poll, bits=8, name='poll', alias=self.alias),
            precision=self._make_sint(precision, bits=8, name='precision', alias=self.alias),
            root_delay=self._make_short(root_delay, signed=signed, name='root delay'),
            root_dispersion=self._make_short(root_dispersion, signed=signed, name='root dispersion'),
            reference_id=self._make_reference_id(reference_id),
            reference_timestamp=self._make_timestamp(reference_timestamp, name='reference timestamp'),
            origin_timestamp=self._make_timestamp(origin_timestamp, name='origin timestamp'),
            receive_timestamp=self._make_timestamp(receive_timestamp, name='receive timestamp'),
            transmit_timestamp=self._make_timestamp(transmit_timestamp, name='transmit timestamp'),
            trailer=b''.join(extensions) + mac,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, an NTP message header's."""
        return NTP_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_NTPMessage') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'leap': data.leap,
            'version': data.version,
            'mode': data.mode,
            'stratum': data.stratum,
            'poll': data.poll,
            'precision': data.precision,
            'root_delay': data.root_delay,
            'root_dispersion': data.root_dispersion,
            'reference_id': data.reference_id,
            'reference_timestamp': data.reference_timestamp,
            'origin_timestamp': data.origin_timestamp,
            'receive_timestamp': data.receive_timestamp,
            'transmit_timestamp': data.transmit_timestamp,
            'extension_fields': data.get('extension_fields'),
            'key_id': data.get('key_id'),
            'digest': data.get('digest'),
        }

    @staticmethod
    def _read_short(value: 'int', *, signed: 'bool') -> 'float':
        """Read a 32-bit fixed-point number of seconds, its point between bits 15 and 16.

        Args:
            value: The 32 bits.
            signed: Whether they are two's complement, as before NTPv4
                (:rfc:`1305#appendix-A`); NTPv4's short format is unsigned
                (:rfc:`5905#section-6`).

        Returns:
            The seconds.

        """
        return (value - (1 << 32) if signed and value & 0x8000_0000 else value) / 0x1_0000

    def _make_short(self, value: 'float', *, signed: 'bool', name: 'str') -> 'int':
        """Make a 32-bit fixed-point number of seconds.

        Args:
            value: The seconds, a multiple of 2\\ :sup:`-16`.
            signed: Whether the field is two's complement.
            name: Name of the field, for the error message.

        Returns:
            The 32 bits.

        Raises:
            ProtocolError: If ``value`` is no number, is no multiple of
                2\\ :sup:`-16`, or does not fit the field.

        """
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not float(value * 0x1_0000).is_integer():
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        units = int(value * 0x1_0000)
        if signed:
            return self._make_sint(units, bits=32, name=name, alias=self.alias)
        return self._make_uint(units, bits=32, name=name, alias=self.alias)

    def _read_reference_id(self, value: 'bytes', *, version: 'int',
                           stratum: 'int') -> 'Enum_ReferenceID | Enum_KissCode | ipaddress.IPv4Address | bytes':
        """Read a Reference ID by the Stratum.

        Args:
            value: Its four octets.
            version: Version Number of the message.
            stratum: Stratum of the message.

        Returns:
            At stratum 1, or 0 before NTPv4, a reference identifier; at stratum 0
            in NTPv4, a kiss code; at stratum 2 or more, an IPv4 address before
            NTPv4. Otherwise, or for four zero octets, the octets.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, an identifier or a code
                is not left-justified, zero-padded ASCII.

        """
        if stratum >= 2:
            return ipaddress.IPv4Address(value) if version < 4 else value
        if not any(value):
            return value
        text = value.rstrip(b'\x00')
        if b'\x00' in text or not all(0x20 <= octet <= 0x7E for octet in text):
            name = 'kiss code' if stratum == 0 and version == 4 else 'reference identifier'
            nonconforming(f'{self.alias}: invalid {name}: {value!r}, not zero-padded ASCII',
                          mimic=engine_verdict(_NTP_MIMIC, 'reference_id'))
            return value
        # NOTE: Looked up by value, as ``get()`` looks a str up by name first.
        if stratum == 0 and version == 4:
            return Enum_KissCode(text.decode('ascii'))
        return Enum_ReferenceID(text.decode('ascii'))

    def _make_reference_id(self, value: 'Optional[Enum_ReferenceID | Enum_KissCode | str | ipaddress.IPv4Address | bytes]') -> 'bytes':  # pylint: disable=line-too-long
        """Make a Reference ID.

        Args:
            value: An identifier, a code or its text, an IPv4 address, or the four
                octets; four zero octets for :data:`None`.

        Returns:
            The four octets.

        Raises:
            ProtocolError: If ``value`` is text of other than one to four printable
                ASCII characters, or octets of other than four.

        """
        if value is None:
            return bytes(4)
        if isinstance(value, ipaddress.IPv4Address):
            return value.packed
        if isinstance(value, str):
            if not 1 <= len(value) <= 4 or not all(' ' <= char <= '~' for char in value):
                raise ProtocolError(f'{self.alias}: invalid reference ID: {value!r}')
            return value.encode('ascii').ljust(4, b'\x00')
        return self._make_octets(value, size=4, name='reference ID', alias=self.alias)

    @staticmethod
    def _read_timestamp(value: 'int') -> 'NTPTimestamp':
        """Read a 64-bit NTP timestamp (:rfc:`5905#section-6`).

        Args:
            value: The 64 bits.

        Returns:
            The timestamp.

        """
        return NTPTimestamp(seconds=value >> 32, fraction=value & 0xFFFF_FFFF)

    def _make_timestamp(self, value: 'NTPTimestamp | Mapping[str, int] | int', *, name: 'str') -> 'int':
        """Make a 64-bit NTP timestamp.

        Args:
            value: The timestamp, a mapping of its keys, or its 64 bits.
            name: Name of the field, for the error message.

        Returns:
            The 64 bits.

        Raises:
            ProtocolError: If ``value`` or its seconds or fraction does not fit.

        """
        if isinstance(value, collections.abc.Mapping):
            seconds = self._make_uint(value['seconds'], bits=32, name=f'{name} seconds', alias=self.alias)
            fraction = self._make_uint(value['fraction'], bits=32, name=f'{name} fraction', alias=self.alias)
            return seconds << 32 | fraction
        return self._make_uint(value, bits=64, name=name, alias=self.alias)

    def _split_trailer(self, version: 'int', trailer: 'bytes') -> 'Split':
        """Split the octets after the header into its extension fields and its MAC.

        :data:`~pcapkit.utilities.config.MIMIC` at ``wireshark`` splits them as
        :meth:`_split_wireshark` does, and at ``scapy`` as :meth:`_split_scapy`
        does where Scapy reads a MAC. Otherwise an NTPv4 message holds extension
        fields while more than 24 octets remain (:rfc:`7822#section-3`), and an
        NTPv2 or NTPv3 message an authenticator alone.

        Args:
            version: Version Number of the message.
            trailer: The octets after its header.

        Returns:
            The octets of each extension field and of the MAC, or why an extension
            field runs short of its Field Type and Length or past the message.

        """
        if config.MIMIC == 'wireshark':
            return self._split_wireshark(trailer)
        if config.MIMIC == 'scapy':
            split = self._split_scapy(trailer)
            if split is not None:
                return split
        if version != 4:
            return [], trailer
        spans = []  # type: list[bytes]
        pos = 0
        while len(trailer) - pos > NTP_MAC_MAX:
            size = int.from_bytes(trailer[pos + 2:pos + 4], 'big')
            if size < 4 or pos + size > len(trailer):
                return f'{self.alias}: invalid extension field length: {size}, where {len(trailer) - pos} octets remain'
            spans.append(trailer[pos:pos + size])
            pos += size
        return spans, trailer[pos:]

    def _read_extension_field(self, span: 'bytes') -> 'Data_ExtensionField':
        """Read an extension field from its octets.

        Args:
            span: Its octets, of four or more.

        Returns:
            The extension field, its Length as read.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, its Length is shorter
                than 16 octets or, else, not a multiple of four.

        """
        code = int.from_bytes(span[:2], 'big')
        size = int.from_bytes(span[2:4], 'big')
        if size < NTP_EXTENSION_MIN:
            nonconforming(f'{self.alias}: invalid extension field length: {size}, '
                          f'short of {NTP_EXTENSION_MIN} octets', mimic=engine_verdict(_NTP_MIMIC, 'extension_short'))
        elif size % 4:
            nonconforming(f'{self.alias}: invalid extension field length: {size}, not a multiple of 4',
                          mimic=engine_verdict(_NTP_MIMIC, 'extension_unaligned'))
        return Data_ExtensionField(type=Enum_ExtensionField.get(code), length=size, value=span[4:])

    def _make_extension_fields(self, fields: 'Iterable[Data_ExtensionField | Mapping[str, Any]]') -> 'list[bytes]':
        """Make the extension fields of a message.

        Args:
            fields: Each a mapping of its ``type``, ``value`` and optionally
                ``length``.

        Returns:
            The octets of each.

        Raises:
            ProtocolError: If one is no mapping, or a value does not fit its field.

        """
        made = []  # type: list[bytes]
        for field in fields:
            if not isinstance(field, collections.abc.Mapping):
                raise ProtocolError(f'{self.alias}: invalid extension field: {field!r}')
            value = self._make_bytes(field.get('value', b''), name='extension field value')
            size = field.get('length')
            code = self._make_index(field['type'], Enum_ExtensionField, bits=16,
                                    name='extension field type', alias=self.alias)
            size = self._make_uint(4 + len(value) if size is None else size, bits=16,
                                   name='extension field length', alias=self.alias)
            made.append(int(code).to_bytes(2, 'big') + size.to_bytes(2, 'big') + value)
        return made

    @staticmethod
    def _split_wireshark(trailer: 'bytes') -> 'Split':
        """Split the octets after the header as ``dissect_ntp_std`` does, in any version.

        Extension fields run while a Length of 16 octets or more fits what remains;
        the rest is the MAC, but where it is shorter than 20 octets and no
        crypto-NAK, the last extension field is taken back into it.

        Args:
            trailer: The octets after the header.

        Returns:
            The octets of each extension field and of the MAC.

        """
        sizes = []  # type: list[int]
        end = 0
        while len(trailer) - end >= NTP_EXTENSION_MIN:
            size = int.from_bytes(trailer[end + 2:end + 4], 'big')
            if size < NTP_EXTENSION_MIN or len(trailer) - end < size:
                break
            sizes.append(size)
            end += size
        rest = trailer[end:]
        if sizes and rest and rest != bytes(4) and len(rest) < NTP_WIRESHARK_MAC_MIN:
            end -= sizes.pop()
        spans = []  # type: list[bytes]
        pos = 0
        for size in sizes:
            spans.append(trailer[pos:pos + size])
            pos += size
        return spans, trailer[end:]

    def _split_scapy(self, trailer: 'bytes') -> 'Optional[Split]':
        """Split the octets after the header as ``NTPHeader.guess_payload_class`` does, in any version.

        They are a MAC alone where its digest is 16, 20, 32, 48 or 64 octets; else,
        past 20 octets, extension fields before a 20-octet MAC, each to its Length
        or the end of the fields where it runs past them, or to that end for a
        Length of zero, and a last one where under 16 octets remain.

        Args:
            trailer: The octets after the header.

        Returns:
            The octets of each extension field and of the MAC, or why one is
            shorter than its Field Type and Length; :obj:`None` for 20 octets or
            fewer, which Scapy keeps as a raw payload.

        """
        if len(trailer) - 4 in NTP_SCAPY_DIGESTS:
            return [], trailer
        if len(trailer) <= NTP_SCAPY_MAC:
            return None
        area, spans = trailer[:-NTP_SCAPY_MAC], []  # type: bytes, list[bytes]
        while area:
            size = min(int.from_bytes(area[2:4], 'big'), len(area)) or len(area)
            if len(area) < NTP_EXTENSION_MIN:
                size = len(area)
            if size < 4:
                return f'{self.alias}: invalid extension field: {size} octet(s), short of its Field Type and Length'
            spans.append(area[:size])
            area = area[size:]
        return spans, trailer[-NTP_SCAPY_MAC:]
