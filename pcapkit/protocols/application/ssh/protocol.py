# -*- coding: utf-8 -*-
"""SSH - Secure Shell Transport Layer Protocol
=================================================

.. module:: pcapkit.protocols.application.ssh.protocol

:mod:`pcapkit.protocols.application.ssh.protocol` holds
:class:`~pcapkit.protocols.application.ssh.protocol.SSH`, the extractor for the
cleartext part of the Secure Shell (SSH) Transport Layer Protocol [:rfc:`4253`]
at TCP port 22 (:rfc:`4253#section-4.1`).

.. versionadded:: 1.11.0

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.ssh.message_number import MessageNumber as Enum_MessageNumber
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ssh.const import (_WIRESHARK_PACKET_LENGTH_MAX, SSH_BLOCK_SIZE,
                                                     SSH_COMPAT_VERSION, SSH_IDENTIFICATION,
                                                     SSH_IDENTIFICATION_MAX, SSH_PADDING_MIN,
                                                     SSH_SOFTWARE_VERSION)
from pcapkit.protocols.application.ssh.data import SSH as Data_SSH
from pcapkit.protocols.application.ssh.data import BinaryPacket as Data_BinaryPacket
from pcapkit.protocols.application.ssh.data import VersionExchange as Data_VersionExchange
from pcapkit.protocols.application.ssh.schema import SSH as Schema_SSH
from pcapkit.protocols.application.ssh.schema import ssh_exchange_length, ssh_packet_length
from pcapkit.utilities import config
from pcapkit.utilities.compat import StrEnum, auto
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Match, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['SSH']

#: The TCP port registry :meth:`SSH.__index__` reads its port from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_TCP: 'ModuleDescriptor[AppType_TCP]' = ModuleDescriptor('pcapkit.const.reg.apptype.tcp', 'TCP')


class Type(EnumLookup, StrEnum):
    """SSH packet type.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`).

    """

    #: Protocol version exchange.
    VERSION_EXCHANGE = auto()
    #: Binary packet.
    BINARY_PACKET = auto()


class SSH(Application[Data_SSH, Schema_SSH],
          data=Data_SSH, schema=Schema_SSH):
    """This class implements the Secure Shell (SSH) Transport Layer Protocol,
    as far as its octets are cleartext.

    One segment carries no session state, so each layer is the first of these
    that opens the rest of it:

    * a binary packet (:rfc:`4253#section-6`) as sent before the first key
      exchange ends, unencrypted: its ``packet_length`` ends in the segment,
      the packet is a multiple of 8 octets, and its ``padding_length`` leaves a
      payload of at least the message number, which is read from
      :class:`~pcapkit.const.ssh.message_number.MessageNumber`
      (:rfc:`4250#section-4.1`); the rest of the payload is kept undecoded;
    * a protocol version exchange (:rfc:`4253#section-4.2`): the lines a server
      may send before its identification string, and the string, through its
      LF, with a protocol version of ``2.0`` or ``1.99``
      (:rfc:`4253#section-5.1`), since another names another layout of the
      packets after it.

    A further binary packet after either, in the segment, is read as a further
    layer of this class. The packets after ``SSH_MSG_NEWKEYS`` are encrypted
    (:rfc:`4253#section-7.3`), so what follows one in its segment stays
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. An encrypted packet is
    opaque in a later segment too: its ``packet_length`` is encrypted, so it
    almost never ends in the segment on a multiple of 8 octets, or, where it
    is left in clear, the encrypted rest is a multiple of the block size
    (:rfc:`5647#section-7.2`), and the packet is not. Other octets are refused,
    so on a TCP port each such segment is kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

    A layer that breaks one of these format and value rules warns on a parse
    and is refused on a construction, as :ref:`rfc-conformance` has it:

    * an identification string of more than 255 octets, its line end included,
      or holding a null character (:rfc:`4253#section-4.2`);
    * a software version that is not printable US-ASCII without whitespace and
      the minus sign, which is kept as :class:`bytes` where it is not ASCII;
    * an identification string not terminated by CR LF, but for protocol
      version ``1.99``, after which a server sends no CR
      (:rfc:`4253#section-5.1`);
    * a binary packet of less than 4 octets of padding (:rfc:`4253#section-6`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or
    ``'scapy'``, each is read and built silently, as neither checks them. With
    ``'wireshark'``, a packet length of 32768 or more, which
    :rfc:`4253#section-6.1` allows, warns on a parse, a rebuild and a
    construction, and is built, as Wireshark flags it.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Secure Shell Transport Layer Protocol"]':
        """Name of current protocol."""
        return 'Secure Shell Transport Layer Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its binary packet or
        protocol version exchange."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SSH':  # pylint: disable=unused-argument
        """Read Secure Shell Transport Layer Protocol (SSH).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the packet opens with no cleartext binary packet
                or protocol version exchange; or, on a construction, if it
                breaks a format or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a
                rule, once per rule, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``; or, on any of the three with ``'wireshark'``, if
                its packet length is 32768 or more.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        ssh = self._read_binary_packet(data)  # type: Optional[Data_SSH]
        if ssh is None:
            ssh = self._read_version_exchange(data)
        if ssh is None:
            raise ProtocolError('SSH: invalid packet format: no binary packet or protocol version exchange')
        return self._decode_next_layer(ssh, -1, length - len(data))

    def make(self, *,
             number: 'Optional[Enum_MessageNumber | int]' = None,
             body: 'Optional[bytes | bytearray]' = None,
             padding: 'Optional[bytes | bytearray]' = None,
             lines: 'Optional[Iterable[bytes | bytearray]]' = None,
             protoversion: 'Optional[str | bytes | bytearray]' = None,
             softwareversion: 'Optional[str | bytes | bytearray]' = None,
             comments: 'Optional[str | bytes | bytearray]' = None,
             crlf: 'Optional[bool]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_SSH':
        """Make (construct) packet data.

        A binary packet takes ``number``, ``body`` and ``padding``, and a
        protocol version exchange ``softwareversion``, ``lines``,
        ``protoversion``, ``comments`` and ``crlf``. The octets are checked to
        read back as made.

        Args:
            number: Message number, a
                :class:`~pcapkit.const.ssh.message_number.MessageNumber` member
                or its :class:`int` value.
            body: The payload after the message number; :obj:`None` for none.
            padding: Random padding; :obj:`None` writes the fewest zeros, at
                least 4, that make the packet a multiple of 8 octets.
            lines: Lines before the identification string, each as sent, with
                its line end; :obj:`None` for none.
            protoversion: Protocol version; :obj:`None` for ``2.0``.
            softwareversion: Software version.
            comments: Comments, written after a single SP; :obj:`None` writes
                neither.
            crlf: Whether the identification string ends with CR LF, rather
                than LF alone; :obj:`None` for CR LF.
            payload: Octets after the packet or exchange, e.g. a further
                packet in the same segment.
            **kwargs: Arbitrary keyword arguments.

        A :obj:`str` is encoded as UTF-8, and :class:`bytes` are written
        verbatim.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If not exactly one of ``number`` and
                ``softwareversion`` is given, or with the other's keywords; if
                ``number`` is a name, a :obj:`bool`, or a member or code the
                8-bit field cannot carry; or if the octets made would not read
                back as made. On a construction, :meth:`read` then refuses
                those breaking a format or value rule.

        """
        exchange = (lines, protoversion, softwareversion, comments, crlf)
        if number is not None and all(item is None for item in exchange):
            data = self._make_binary_packet(number, body, padding)
        elif softwareversion is not None and body is None and padding is None and number is None:
            data = self._make_version_exchange(lines, protoversion, softwareversion, comments, crlf)
        else:
            raise ProtocolError('SSH: invalid packet type: give one of number and softwareversion, '
                                'with its own keywords alone')
        return Schema_SSH(data=data, payload=payload)

    ##########################################################################
    # Data models.
    ##########################################################################

    @classmethod
    def __index__(cls) -> 'int':  # type: ignore[override]
        """Numeral registry index of the protocol.

        Returns:
            Numeral registry index of the protocol in `IANA`_ service names and
            port numbers: TCP port 22, the port of
            :attr:`TCP.ssh_22 <pcapkit.const.reg.apptype.tcp.TCP.ssh_22>` as an
            :class:`int`, which
            :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return int(_TCP.klass.ssh_22)  # type: ignore[call-overload]

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_SSH') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        if getattr(data, 'type', None) == Type.BINARY_PACKET:
            return {
                'number': getattr(data, 'number', None),
                'body': getattr(data, 'body', None),
                'padding': getattr(data, 'padding', None),
                'payload': cls._make_payload(data),
            }
        return {
            'lines': getattr(data, 'lines', None),
            'protoversion': getattr(data, 'protoversion', None),
            'softwareversion': getattr(data, 'softwareversion', None),
            'comments': getattr(data, 'comments', None),
            'crlf': getattr(data, 'crlf', None),
            'payload': cls._make_payload(data),
        }

    def _read_binary_packet(self, data: 'bytes', *, report: 'bool' = True) -> 'Optional[Data_BinaryPacket]':
        """Read ``data`` as a cleartext binary packet.

        Args:
            data: Octets of the layer.
            report: Whether to report a format or value rule the packet
                breaks, through
                :func:`~pcapkit.utilities.conformance.nonconforming`; a check
                of what :meth:`make` wrote leaves it to the parse after.

        Returns:
            The packet, or :obj:`None` if ``data`` is no such packet (see
            :func:`~pcapkit.protocols.application.ssh.schema.ssh_packet_length`).

        """
        if ssh_packet_length(data) != len(data):
            return None
        packet_length = len(data) - 4
        padding_length = data[4]
        end = len(data) - padding_length

        if report and padding_length < SSH_PADDING_MIN:
            nonconforming(f'SSH: invalid padding length: {padding_length}', mimic=self._mimic())
        if report and config.MIMIC == 'wireshark' and packet_length >= _WIRESHARK_PACKET_LENGTH_MAX:
            # NOTE: RFC 4253 allows the length, so it is reported but built (#3354).
            anomalous(f'SSH: overly large packet length: {packet_length}')
        return Data_BinaryPacket(
            type=Type.BINARY_PACKET,
            packet_length=packet_length,
            padding_length=padding_length,
            number=Enum_MessageNumber.get(data[5]),
            body=data[6:end],
            padding=data[end:],
        )

    def _make_binary_packet(self, number: 'Enum_MessageNumber | int', body: 'Optional[bytes | bytearray]',
                            padding: 'Optional[bytes | bytearray]') -> 'bytes':
        """Make a cleartext binary packet.

        Args:
            number: Message number.
            body: The payload after the message number, :obj:`None` for none.
            padding: Random padding, :obj:`None` for the fewest zeros.

        Returns:
            The packet.

        Raises:
            ProtocolError: If ``number`` is no message number the field can
                carry, ``body`` or ``padding`` is not octets, the padding is
                more than 255 octets, or the packet is not a multiple of 8
                octets.

        """
        number_ = self._make_index(number, Enum_MessageNumber, bits=8, name='message number')
        body_ = self._make_bytes(b'' if body is None else body, 'body')
        if padding is None:
            used = 6 + len(body_) + SSH_PADDING_MIN
            padding_ = bytes(SSH_PADDING_MIN + -used % SSH_BLOCK_SIZE)
        else:
            padding_ = self._make_bytes(padding, 'padding')
        if len(padding_) > 0xFF:
            raise ProtocolError(f'SSH: invalid padding: {len(padding_)} octets, more than 255')

        packet_length = 2 + len(body_) + len(padding_)
        made = packet_length.to_bytes(4, 'big') + bytes((len(padding_), int(number_))) + body_ + padding_
        if self._read_binary_packet(made, report=False) is None:
            raise ProtocolError(f'SSH: invalid binary packet: {len(made)} octets, not a multiple of '
                                f'{SSH_BLOCK_SIZE}')
        return made

    def _read_version_exchange(self, data: 'bytes', *,
                               report: 'bool' = True) -> 'Optional[Data_VersionExchange]':
        """Read ``data`` as a protocol version exchange.

        Args:
            data: Octets of the layer.
            report: Whether to report a format or value rule the
                identification string breaks, as for :meth:`_read_binary_packet`.

        Returns:
            The exchange, or :obj:`None` if ``data`` is no such exchange (see
            :func:`~pcapkit.protocols.application.ssh.schema.ssh_exchange_length`).

        """
        if ssh_exchange_length(data) != len(data):
            return None
        sent = tuple(line + b'\n' for line in data.split(b'\n')[:-1])
        string = sent[-1]
        crlf = string.endswith(b'\r\n')
        # NOTE: ``ssh_exchange_length`` has matched the string.
        match = cast('Match[bytes]', SSH_IDENTIFICATION.match(string, 0, len(string) - (2 if crlf else 1)))
        protoversion = match.group('protoversion')
        softwareversion = match.group('softwareversion')
        comments = match.group('comments')

        if report:
            mimic = self._mimic()
            if len(string) > SSH_IDENTIFICATION_MAX:
                nonconforming(f'SSH: invalid identification string length: {len(string)}', mimic=mimic)
            if b'\x00' in string:
                nonconforming('SSH: invalid identification string: holds a null character', mimic=mimic)
            if SSH_SOFTWARE_VERSION.match(softwareversion) is None:
                nonconforming('SSH: invalid software version: not printable US-ASCII without whitespace '
                              'and the minus sign', mimic=mimic)
            if not crlf and protoversion != SSH_COMPAT_VERSION:
                nonconforming('SSH: invalid identification string: not terminated by CR LF', mimic=mimic)
        return Data_VersionExchange(
            type=Type.VERSION_EXCHANGE,
            lines=sent[:-1],
            protoversion=protoversion.decode('ascii'),
            softwareversion=self._decode_text(softwareversion, 'ascii'),
            comments=None if comments is None else self._decode_text(comments, 'utf-8'),
            crlf=crlf,
        )

    def _make_version_exchange(self, lines: 'Optional[Iterable[bytes | bytearray]]',
                               protoversion: 'Optional[str | bytes | bytearray]',
                               softwareversion: 'str | bytes | bytearray',
                               comments: 'Optional[str | bytes | bytearray]',
                               crlf: 'Optional[bool]') -> 'bytes':
        """Make a protocol version exchange.

        Args:
            lines: Lines before the identification string, :obj:`None` for none.
            protoversion: Protocol version, :obj:`None` for ``2.0``.
            softwareversion: Software version.
            comments: Comments, :obj:`None` for none.
            crlf: Whether the string ends with CR LF, :obj:`None` for CR LF.

        Returns:
            The lines and the identification string.

        Raises:
            ProtocolError: If ``lines`` is not an iterable of octets, a text is
                neither :obj:`str` nor octets, or the octets would not read
                back as made, including if a binary packet opens them.

        """
        try:
            sent = tuple(self._make_bytes(line, 'line') for line in (lines or ()))
        except TypeError as error:
            raise ProtocolError(f'SSH: invalid lines: must be an iterable of bytes, not {lines!r}') from error
        fields = (b'2.0' if protoversion is None else self._make_text(protoversion),
                  self._make_text(softwareversion),
                  None if comments is None else self._make_text(comments))
        string = b'SSH-' + fields[0] + b'-' + fields[1]
        if fields[2] is not None:
            string += b' ' + fields[2]
        newline = crlf is None or bool(crlf)
        made = b''.join(sent) + string + (b'\r\n' if newline else b'\n')

        info = self._read_version_exchange(made, report=False)
        if info is None or ssh_packet_length(made) is not None or info.lines != sent or info.crlf != newline \
                or (info.protoversion.encode('ascii'), self._make_text(info.softwareversion),
                    None if info.comments is None else self._make_text(info.comments)) != fields:
            raise ProtocolError(f'SSH: invalid protocol version exchange: {made!r}')
        return made

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor: a further cleartext binary packet, or the rest undissected.

        A TCP segment may carry several packets, after a protocol version
        exchange or after a packet. So the ``-1`` remainder is dissected as
        this class when a whole cleartext binary packet opens it (see
        :func:`~pcapkit.protocols.application.ssh.schema.ssh_packet_length`),
        and is otherwise kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
        :meth:`Application._import_next_layer
        <pcapkit.protocols.application.application.Application._import_next_layer>`
        keeps it. It is kept so after ``SSH_MSG_NEWKEYS`` too, since the
        packets after it are encrypted (:rfc:`4253#section-7.3`).

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the segment) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further packet, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        """
        data = self.__header__.data
        newkeys = ssh_packet_length(data) == len(data) and data[5] == Enum_MessageNumber.SSH_MSG_NEWKEYS
        if proto == -1 and not self._sigterm and not newkeys \
                and ssh_packet_length(self._get_payload()[:length]) is not None:
            return self._import_next_packet(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super()._import_next_layer(proto, length, packet=packet)

    @beholder  # type: ignore[arg-type]
    def _import_next_packet(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                            packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import the further packet :meth:`_import_next_layer` found.

        Arguments:
            proto: next layer protocol index, the ``-1`` sentinel
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class, or of :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            carrying the parser's ``error`` when
            :func:`~pcapkit.corekit.decorators.beholder` replaces a packet that
            fails to parse.

        """
        file_ = self._get_payload()
        return self._parse_next_layer(type(self), file_, len(file_) if length is None else length,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx)

    @staticmethod
    def _decode_text(text: 'bytes', encoding: 'str') -> 'str | bytes':
        """Decode a text, keeping octets ``encoding`` cannot decode as :class:`bytes`.

        Args:
            text: Octets of the text.
            encoding: Its encoding, ``'ascii'`` or ``'utf-8'``.

        Returns:
            The text decoded, or ``text`` itself if it is not in ``encoding``.

        """
        try:
            return text.decode(encoding)
        except UnicodeDecodeError:
            return text

    @staticmethod
    def _make_text(text: 'str | bytes | bytearray') -> 'bytes':
        """Encode a text; :class:`bytes` and a :class:`bytearray` are written verbatim.

        Args:
            text: Text to encode.

        Returns:
            The octets of the text, a :obj:`str` encoded as UTF-8.

        Raises:
            ProtocolError: If ``text`` is of another type, or a :obj:`str`
                UTF-8 cannot encode.

        """
        if isinstance(text, (bytes, bytearray)):
            return bytes(text)
        if not isinstance(text, str):
            raise ProtocolError(f'SSH: invalid text: must be a str, bytes or bytearray, not {text!r}')
        try:
            return text.encode('utf-8')
        except UnicodeError as error:
            raise ProtocolError(f'SSH: cannot encode {text!r} as UTF-8') from error

    @staticmethod
    def _make_bytes(value: 'bytes | bytearray', name: 'str') -> 'bytes':
        """Check that ``value`` is octets.

        Args:
            value: Value to check.
            name: What it is, for the error.

        Returns:
            ``value`` as :class:`bytes`.

        Raises:
            ProtocolError: If ``value`` is neither :class:`bytes` nor a
                :class:`bytearray`.

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise ProtocolError(f'SSH: invalid {name}: must be bytes or bytearray, not {value!r}')

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a layer breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'``, as ``ssh_dissect_protocol`` and
            ``ssh_dissect_key_exchange`` in
            :file:`epan/dissectors/packet-ssh.c` check none of the rules, and
            under ``'scapy'``, as ``SSHVersionExchange`` and ``SSH`` in
            :file:`scapy/layers/ssh.py` check none either; :obj:`None`
            otherwise, since DPKT does not dissect SSH.

        """
        return 'accept' if config.MIMIC in ('wireshark', 'scapy') else None
