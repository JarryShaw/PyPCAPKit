# -*- coding: utf-8 -*-
"""NNTP - Network News Transfer Protocol
===========================================

.. module:: pcapkit.protocols.application.nntp.protocol

:mod:`pcapkit.protocols.application.nntp.protocol` holds
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP`, the extractor for the
Network News Transfer Protocol (NNTP) [:rfc:`3977`] at TCP port 119
(:rfc:`3977#section-3.1`), with its STARTTLS [:rfc:`4642`, :rfc:`8143`], AUTHINFO
[:rfc:`4643`], STREAMING [:rfc:`4644`], LIST [:rfc:`6048`] and COMPRESS
[:rfc:`8054`] extensions.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.nntp.command import Command as Enum_Command
from pcapkit.const.nntp.response_code import ResponseCode as Enum_ResponseCode
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.nntp.const import (NNTP_ARGUMENT, NNTP_ARGUMENT_MAX,
                                                      NNTP_ARGUMENTS, NNTP_BASE_COMMANDS,
                                                      NNTP_COMMAND, NNTP_COMMAND_MAX,
                                                      NNTP_DATASTREAM_COMMANDS, NNTP_LONG_RESPONSES,
                                                      NNTP_MULTILINE, NNTP_OCTET_COMMANDS,
                                                      NNTP_RESPONSE, NNTP_RESPONSE_MAX, NNTP_TEXT,
                                                      NNTP_TOKEN)
from pcapkit.protocols.application.nntp.data import NNTP as Data_NNTP
from pcapkit.protocols.application.nntp.data import Block as Data_Block
from pcapkit.protocols.application.nntp.data import Command as Data_Command
from pcapkit.protocols.application.nntp.data import Response as Data_Response
from pcapkit.protocols.application.nntp.schema import NNTP as Schema_NNTP
from pcapkit.utilities import config
from pcapkit.utilities.compat import StrEnum, auto
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall
from pcapkit.utilities.lines import block_end, join_lines, split_lines, unstuff

if TYPE_CHECKING:
    from typing import Any, Iterable, NoReturn, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP

__all__ = ['NNTP']

#: The TCP port registry :meth:`NNTP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_TCP: 'ModuleDescriptor[AppType_TCP]' = ModuleDescriptor('pcapkit.const.reg.apptype.tcp', 'TCP')


class Type(EnumLookup, StrEnum):
    """NNTP packet type.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`).

    """

    #: Response packet.
    RESPONSE = auto()
    #: Command packet.
    COMMAND = auto()
    #: Multi-line data block packet.
    BLOCK = auto()


class NNTP(Application[Data_NNTP, Schema_NNTP],
           data=Data_NNTP, schema=Schema_NNTP):
    """This class implements Network News Transfer Protocol.

    One segment carries no session state, so it reads as the first of these
    that it is, whole:

    * a response: an initial line of a three-digit code and its text
      (:rfc:`3977#section-3.2`), alone, or, for a multi-line code, followed by
      a multi-line data block (:rfc:`3977#section-3.1.1`);
    * a command, one line of a keyword and its arguments
      (:rfc:`3977#section-3.1`), or ``TAKETHIS`` followed by the article it
      streams (:rfc:`4644#section-2.5`);
    * a multi-line data block alone: the rest of a multi-line response, or an
      article posted after a ``335`` or ``340`` response
      (:rfc:`3977#section-6.3`).

    A block, ended by the first line holding a single period, is read whole
    from one segment, so a segment holding an initial line and more lines but
    not that end, or more after it, is refused: it may as well hold several
    pipelined commands or responses (:rfc:`3977#section-3.5`). Octets that are
    not whole lines are refused too, so on a TCP port each such segment is kept
    as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. A line of a block, or
    a client's answer to a SASL challenge (:rfc:`4643#section-3.2`), alone in a
    segment reads as a command if it can, since only the session marks either.

    A code's arguments are read into :attr:`Response.args
    <pcapkit.protocols.application.nntp.data.Response.args>` by their grammar
    (:rfc:`3977#section-9.4.2`), and the rest of the text is the trailing
    comment, which a client must not act on (:rfc:`3977#section-3.2`). Text and
    arguments are UTF-8 (:rfc:`3977#section-3.1`), but for AUTHINFO's, which may
    be any octets but NUL, CR and LF (:rfc:`4643#section-3.1`), so each is
    decoded as UTF-8 and kept as :class:`bytes` where it is not.

    A line that breaks one of these format and value rules warns on a parse
    and is refused on a construction, as :ref:`rfc-conformance` has it
    (:issue:`3234`):

    * an initial response line of more than 512 octets, CRLF included, but for
      a ``283`` or ``383`` response (:rfc:`3977#section-3.1`,
      :rfc:`4643#section-2.4`);
    * response text that is not UTF-8 or holds a NUL or DEL
      (:rfc:`3977#section-9.4.1`), or that does not open with the arguments
      its code has (:rfc:`3977#section-9.4.2`);
    * a command line of more than 512 octets, CRLF included, or an argument
      of more than 497, for a command :rfc:`3977` defines, since a server may
      relax both for an extension's (:rfc:`3977#section-3.1`);
    * an argument that is not a ``token`` of UTF-8 (:rfc:`3977#section-9.8`),
      but for AUTHINFO's;
    * a line of a block that holds a NUL, CR or LF (:rfc:`3977#section-3.1.1`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each is
    read and built silently, as Wireshark's ``dissect_nntp`` in
    :file:`epan/dissectors/packet-nntp.c` checks none of them.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Network News Transfer Protocol"]':
        """Name of current protocol."""
        return 'Network News Transfer Protocol'

    @property
    def length(self) -> 'NoReturn':
        """Header length of current protocol.

        Raises:
            UnsupportedCall: This protocol doesn't support :attr:`length`.

        """
        raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'length'")

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_NNTP':  # pylint: disable=unused-argument
        """Read Network News Transfer Protocol (NNTP).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the packet is no response, command or multi-line
                data block; or, on a construction, if it breaks a format or
                value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a
                rule, once per rule, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        lines = split_lines(schema.data)
        if lines is None:
            raise ProtocolError('NNTP: invalid packet format: not whole lines')
        nntp = self._read_response(lines)  # type: Optional[Data_NNTP]
        if nntp is None:
            nntp = self._read_command(lines)
        if nntp is None:
            nntp = self._read_block(lines)
        if nntp is None:
            raise ProtocolError('NNTP: invalid packet format: no response, command or multi-line data block')
        return nntp

    def make(self, *,
             code: 'Optional[Enum_ResponseCode | int]' = None,
             text: 'Optional[str | bytes | bytearray]' = None,
             lines: 'Optional[Iterable[bytes | bytearray]]' = None,
             cmmd: 'Optional[Enum_Command | str]' = None,
             args: 'Optional[str | bytes | bytearray | Iterable[str | bytes | bytearray]]' = None,
             raw_cmmd: 'Optional[bytes]' = None,
             seps: 'Optional[Iterable[bytes | bytearray]]' = None,
             trail: 'Optional[bytes | bytearray]' = None,
             **kwargs: 'Any') -> 'Schema_NNTP':
        """Make (construct) packet data.

        A response takes ``code``, ``text`` and ``lines``, a command ``cmmd``,
        ``args``, ``raw_cmmd``, ``seps``, ``trail`` and ``lines``, and a
        multi-line data block ``lines`` alone. Each line is terminated with
        CRLF, and the octets are checked to read back as made.

        Args:
            code: Response code, an :class:`int` of three digits (a
                :class:`~pcapkit.const.nntp.response_code.ResponseCode` member
                is one).
            text: Text of the initial line, written after a single SP, the
                code's arguments included; :obj:`None` writes neither. A
                :obj:`str` is encoded as UTF-8; :class:`bytes` are written
                verbatim.
            lines: Lines of a multi-line data block, as sent, dot-stuffed (see
                :func:`~pcapkit.utilities.lines.stuff`); its terminating line
                is written after them. With ``code`` or ``cmmd``, :obj:`None`
                writes no block.
            cmmd: Command keyword, a :class:`str` (a
                :class:`~pcapkit.const.nntp.command.Command` member is one).
            args: Arguments, or one argument; a :obj:`str` is encoded as
                UTF-8, :class:`bytes` are written verbatim.
            raw_cmmd: Keyword as received, written in place of ``cmmd`` when
                the two differ only in case (:rfc:`3977#section-3.1`).
            seps: The run of SP and TAB before each argument; :obj:`None`
                writes a single SP before each.
            trail: The run of SP and TAB before the CRLF; :obj:`None` writes
                none.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If not exactly one of ``code``, ``cmmd`` and
                ``lines`` alone is given, or with another's keywords, or if the
                octets made would not read back as made. On a construction,
                :meth:`read` then refuses those breaking a format or value
                rule.

        """
        command = (args, raw_cmmd, seps, trail)
        if code is not None and cmmd is None and all(item is None for item in command):
            data = self._make_response(code, text, lines)
        elif cmmd is not None and code is None and text is None:
            data = self._make_command(cmmd, args, raw_cmmd, seps, trail, lines)
        elif lines is not None and code is None and text is None and cmmd is None \
                and all(item is None for item in command):
            data = self._make_block(lines)
        else:
            raise ProtocolError('NNTP: invalid packet type: give one of code, cmmd and lines alone, '
                                'with its own keywords alone')
        return Schema_NNTP(data=data)

    @classmethod
    def index_member(cls) -> 'AppType_TCP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`TCP.nntp <pcapkit.const.reg.apptype.tcp.TCP.nntp>`,
            TCP port 119, which
            :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _TCP.klass.nntp  # type: ignore[return-value]

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_NNTP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        kind = getattr(data, 'type', None)
        if kind == Type.RESPONSE:
            return {
                'code': getattr(data, 'code', None),
                'text': getattr(data, 'text', None),
                'lines': getattr(data, 'lines', None),
            }
        if kind == Type.COMMAND:
            return {
                'cmmd': getattr(data, 'cmmd', None),
                'args': getattr(data, 'args', None),
                'raw_cmmd': getattr(data, 'raw_cmmd', None),
                'seps': getattr(data, 'seps', None),
                'trail': getattr(data, 'trail', None),
                'lines': getattr(data, 'lines', None),
            }
        return {
            'lines': getattr(data, 'lines', None),
        }

    def _read_response(self, lines: 'tuple[bytes, ...]', *, report: 'bool' = True) -> 'Optional[Data_Response]':
        """Read ``lines`` as a single-line or a whole multi-line response.

        Args:
            lines: Lines of the segment, CRLF excluded.
            report: Whether to report a format or value rule the lines break,
                through :func:`~pcapkit.utilities.conformance.nonconforming`;
                a check of what :meth:`make` wrote leaves it to the parse after.

        Returns:
            The response, or :obj:`None` if ``lines`` are no response.

        """
        first = lines[0]
        if (match := NNTP_RESPONSE.match(first)) is None:
            return None
        code = Enum_ResponseCode(int(match.group('code')))
        if len(lines) == 1:
            sent = None  # type: Optional[tuple[bytes, ...]]
        elif code in NNTP_MULTILINE and block_end(lines) == len(lines) - 1:
            sent = lines[1:-1]
        else:
            return None

        raw = match.group('text')
        text = None if raw is None else self._decode_text(raw)
        args = self._decode_args(code, raw)
        if report and len(first) + 2 > NNTP_RESPONSE_MAX and code not in NNTP_LONG_RESPONSES:
            nonconforming(f'NNTP: invalid initial response line length: {len(first) + 2}', mimic=self._mimic())
        if report and raw is not None and (isinstance(text, bytes) or NNTP_TEXT.match(raw) is None):
            nonconforming('NNTP: invalid response text: not UTF-8, or holds a NUL or DEL', mimic=self._mimic())
        if report and args is None:
            nonconforming(f'NNTP: invalid response arguments for code {code:03d}', mimic=self._mimic())
        if report and sent is not None:
            self._report_block(sent)
        return Data_Response(
            type=Type.RESPONSE,
            code=code,
            text=text,
            args=args,
            lines=sent,
            body=None if sent is None else tuple(unstuff(line) for line in sent),
        )

    def _make_response(self, code: 'Enum_ResponseCode | int', text: 'Optional[str | bytes | bytearray]',
                       lines: 'Optional[Iterable[bytes | bytearray]]') -> 'bytes':
        """Make a response.

        Args:
            code: Response code.
            text: Text of the initial line, :obj:`None` for none.
            lines: Lines of the block, :obj:`None` for none.

        Returns:
            The response lines, each with its CRLF.

        Raises:
            ProtocolError: If ``code`` is not an :class:`int` of three digits,
                a :obj:`bool` included, or the lines would not read back as
                made.

        """
        if isinstance(code, bool) or not isinstance(code, int) or not 0 <= code <= 999:
            raise ProtocolError(f'NNTP: invalid response code: must be an int of three digits, not {code!r}')
        first = b'%03d' % code
        if text is not None:
            first += b' ' + self._make_text(text)

        made = (first,) if lines is None else (first, *self._make_body(lines), b'.')
        if self._read_response(made, report=False) is None:
            raise ProtocolError(f'NNTP: invalid response: {made!r}')
        return join_lines(made)

    def _read_command(self, lines: 'tuple[bytes, ...]', *, report: 'bool' = True) -> 'Optional[Data_Command]':
        """Read ``lines`` as a command line, and the block a streaming command sends after it.

        Args:
            lines: Lines of the segment, CRLF excluded.
            report: Whether to report a format or value rule the lines break,
                as for :meth:`_read_response`.

        Returns:
            The command, or :obj:`None` if ``lines`` are no command.

        """
        first = lines[0]
        if (match := NNTP_COMMAND.match(first)) is None:
            return None
        raw_cmmd = match.group('cmmd')
        cmmd = Enum_Command(raw_cmmd.decode('ascii'))
        if len(lines) == 1:
            sent = None  # type: Optional[tuple[bytes, ...]]
        elif cmmd in NNTP_DATASTREAM_COMMANDS and block_end(lines) == len(lines) - 1:
            sent = lines[1:-1]
        else:
            return None

        pairs = NNTP_ARGUMENT.findall(match.group('args'))  # type: list[tuple[bytes, bytes]]
        args = tuple(self._decode_text(arg) for _, arg in pairs)
        if report and cmmd in NNTP_BASE_COMMANDS and len(first) + 2 > NNTP_COMMAND_MAX:
            nonconforming(f'NNTP: invalid command line length: {len(first) + 2}', mimic=self._mimic())
        if report and cmmd in NNTP_BASE_COMMANDS and any(len(arg) > NNTP_ARGUMENT_MAX for _, arg in pairs):
            nonconforming('NNTP: invalid argument length: more than 497 octets', mimic=self._mimic())
        if report and cmmd not in NNTP_OCTET_COMMANDS and any(
                isinstance(text, bytes) or NNTP_TOKEN.match(arg) is None for (_, arg), text in zip(pairs, args)):
            nonconforming('NNTP: invalid argument: not a token of UTF-8', mimic=self._mimic())
        if report and sent is not None:
            self._report_block(sent)
        return Data_Command(
            type=Type.COMMAND,
            cmmd=cmmd,
            args=args,
            raw_cmmd=raw_cmmd,
            seps=tuple(sep for sep, _ in pairs),
            trail=match.group('trail'),
            lines=sent,
            body=None if sent is None else tuple(unstuff(line) for line in sent),
        )

    def _make_command(self, cmmd: 'Enum_Command | str',
                      args: 'Optional[str | bytes | bytearray | Iterable[str | bytes | bytearray]]',
                      raw_cmmd: 'Optional[bytes]', seps: 'Optional[Iterable[bytes | bytearray]]',
                      trail: 'Optional[bytes | bytearray]',
                      lines: 'Optional[Iterable[bytes | bytearray]]') -> 'bytes':
        """Make a command line, and the block after it.

        Args:
            cmmd: Command keyword.
            args: Arguments, or one argument; :obj:`None` for none.
            raw_cmmd: Keyword as received.
            seps: The run before each argument, :obj:`None` for a single SP.
            trail: The run before the CRLF, :obj:`None` for none.
            lines: Lines of the block, :obj:`None` for none.

        Returns:
            The command lines, each with its CRLF.

        Raises:
            ProtocolError: If ``cmmd`` is not a :class:`str`, if ``args`` is
                neither an argument nor an iterable of them, if ``seps`` is not
                one run of :class:`bytes` per argument, if ``trail`` is not
                :class:`bytes`, or if the lines would not read back as made.

        """
        if not isinstance(cmmd, str):
            raise ProtocolError(f'NNTP: invalid command: must be a str, not {cmmd!r}')
        keyword = cmmd.encode('utf-8', 'replace')
        if isinstance(raw_cmmd, bytes) and raw_cmmd.upper() == keyword.upper():
            keyword = raw_cmmd

        if args is None:
            items = ()  # type: tuple[str | bytes | bytearray, ...]
        elif isinstance(args, (str, bytes, bytearray)):
            items = (args,)
        else:
            try:
                items = tuple(args)
            except TypeError as error:
                raise ProtocolError(f'NNTP: invalid arguments: must be a str, bytes, bytearray '
                                    f'or an iterable of them, not {args!r}') from error
        params = tuple(self._make_text(item) for item in items)
        runs = self._make_seps(seps, len(params))
        if trail is not None and not isinstance(trail, (bytes, bytearray)):
            raise ProtocolError(f'NNTP: invalid trailing run: must be bytes, not {trail!r}')
        tail = b'' if trail is None else bytes(trail)

        first = keyword + b''.join(run + param for run, param in zip(runs, params)) + tail
        made = (first,) if lines is None else (first, *self._make_body(lines), b'.')
        info = self._read_command(made, report=False)
        if info is None or info.raw_cmmd != keyword or info.seps != runs or info.trail != tail \
                or tuple(arg if isinstance(arg, bytes) else arg.encode('utf-8') for arg in info.args) != params:
            raise ProtocolError(f'NNTP: invalid command line: {first!r}')
        return join_lines(made)

    def _read_block(self, lines: 'tuple[bytes, ...]') -> 'Optional[Data_Block]':
        """Read ``lines`` as a multi-line data block and its terminating line.

        Args:
            lines: Lines of the segment, CRLF excluded.

        Returns:
            The block, or :obj:`None` unless the last line, and only the last,
            holds a single period.

        """
        if block_end(lines) != len(lines) - 1:
            return None
        sent = lines[:-1]
        self._report_block(sent)
        return Data_Block(
            type=Type.BLOCK,
            lines=sent,
            body=tuple(unstuff(line) for line in sent),
        )

    def _make_block(self, lines: 'Iterable[bytes | bytearray]') -> 'bytes':
        """Make a multi-line data block and its terminating line.

        Args:
            lines: Lines as sent.

        Returns:
            The lines and the terminating line, each with its CRLF.

        Raises:
            ProtocolError: If the lines would read back as a response or a
                command.

        """
        made = (*self._make_body(lines), b'.')
        if self._read_response(made, report=False) is not None or self._read_command(made, report=False) is not None:
            raise ProtocolError(f'NNTP: invalid lines: {made!r} read as a response or a command')
        return join_lines(made)

    @staticmethod
    def _decode_args(code: 'Enum_ResponseCode', text: 'Optional[bytes]') -> 'Optional[tuple[str, ...]]':
        """Read the arguments ``code`` has from the text of its initial line.

        Args:
            code: Response code.
            text: Octets after the code and SP, :obj:`None` for none.

        Returns:
            The arguments, empty if ``code`` has none, or :obj:`None` if
            ``text`` does not open with them, or with them in UTF-8.

        """
        if (pattern := NNTP_ARGUMENTS.get(code)) is None:
            return ()
        if text is None or (match := pattern.match(text)) is None:
            return None
        try:
            return tuple(arg.decode('utf-8') for arg in match.groups())
        except UnicodeDecodeError:
            return None

    def _report_block(self, lines: 'tuple[bytes, ...]') -> 'None':
        """Report a line of a multi-line data block holding a NUL, CR or LF.

        Args:
            lines: Lines of the block, CRLF excluded.

        """
        if any(b'\x00' in line or b'\r' in line or b'\n' in line for line in lines):
            nonconforming('NNTP: invalid multi-line data block: a line holds a NUL, CR or LF', mimic=self._mimic())

    @staticmethod
    def _decode_text(text: 'bytes') -> 'str | bytes':
        """Decode text as UTF-8, keeping octets it cannot decode as :class:`bytes`.

        Args:
            text: Octets of the text.

        Returns:
            The text decoded, or ``text`` itself if it is not UTF-8.

        """
        try:
            return text.decode('utf-8')
        except UnicodeDecodeError:
            return text

    @staticmethod
    def _make_text(text: 'str | bytes | bytearray') -> 'bytes':
        """Encode text; :class:`bytes` and a :class:`bytearray` are written verbatim.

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
            raise ProtocolError(f'NNTP: invalid text: must be a str, bytes or bytearray, not {text!r}')
        try:
            return text.encode('utf-8')
        except UnicodeError as error:
            raise ProtocolError(f'NNTP: cannot encode {text!r} as UTF-8') from error

    @staticmethod
    def _make_body(lines: 'Iterable[bytes | bytearray]') -> 'tuple[bytes, ...]':
        """Check the lines of a multi-line data block.

        Args:
            lines: Lines as sent.

        Returns:
            The lines, as :class:`bytes`.

        Raises:
            ProtocolError: If ``lines`` is not an iterable of :class:`bytes`
                and :class:`bytearray`, or a line holds a CRLF or a single
                period, which would end the block early.

        """
        try:
            sent = tuple(bytes(line) if isinstance(line, (bytes, bytearray)) else line for line in lines)
        except TypeError as error:
            raise ProtocolError(f'NNTP: invalid lines: must be an iterable of bytes, not {lines!r}') from error
        if not all(isinstance(line, bytes) and b'\r\n' not in line for line in sent) \
                or block_end(sent) is not None:
            raise ProtocolError(f'NNTP: invalid lines: {sent!r}')
        return sent

    @staticmethod
    def _make_seps(seps: 'Optional[Iterable[bytes | bytearray]]', count: 'int') -> 'tuple[bytes, ...]':
        """Check the run of SP and TAB before each of ``count`` arguments.

        Args:
            seps: The runs, :obj:`None` for a single SP each.
            count: Number of arguments.

        Returns:
            The runs, as :class:`bytes`.

        Raises:
            ProtocolError: If ``seps`` is not an iterable of ``count``
                :class:`bytes` and :class:`bytearray`.

        """
        if seps is None:
            return (b' ',) * count
        try:
            runs = tuple(bytes(sep) if isinstance(sep, (bytes, bytearray)) else sep for sep in seps)
        except TypeError as error:
            raise ProtocolError(f'NNTP: invalid separators: must be an iterable of bytes, not {seps!r}') from error
        if len(runs) != count or not all(isinstance(run, bytes) for run in runs):
            raise ProtocolError(f'NNTP: invalid separators: {runs!r} for {count} arguments')
        return runs

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a line breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'``, as ``dissect_nntp`` in
            :file:`epan/dissectors/packet-nntp.c` checks none of the rules;
            :obj:`None` otherwise, since neither DPKT nor Scapy dissects NNTP.

        """
        return 'accept' if config.MIMIC == 'wireshark' else None
