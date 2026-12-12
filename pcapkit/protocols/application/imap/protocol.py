# -*- coding: utf-8 -*-
"""IMAP - Internet Message Access Protocol
=============================================

.. module:: pcapkit.protocols.application.imap.protocol

:mod:`pcapkit.protocols.application.imap.protocol` holds
:class:`~pcapkit.protocols.application.imap.protocol.IMAP`, the extractor for the
Internet Message Access Protocol (IMAP), version 4rev2 [:rfc:`9051`] and version
4rev1 [:rfc:`3501`], at TCP port 143 (:rfc:`9051#section-2.1`), with its
non-synchronizing literals [:rfc:`7888`].

.. versionadded:: 1.11.0

"""
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.imap.command import Command as Enum_Command
from pcapkit.const.imap.response_code import ResponseCode as Enum_ResponseCode
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.imap.const import (IMAP_COMMAND, IMAP_CONTINUE_REQ, IMAP_DATA,
                                                      IMAP_LITERAL, IMAP_NUMBER64_MAX,
                                                      IMAP_NUMBER_MAX, IMAP_NZ_NUMBER_NAMES,
                                                      IMAP_RESP_CODE, IMAP_STATUS, IMAP_TAG)
from pcapkit.protocols.application.imap.data import IMAP as Data_IMAP
from pcapkit.protocols.application.imap.data import Command as Data_Command
from pcapkit.protocols.application.imap.data import Continuation as Data_Continuation
from pcapkit.protocols.application.imap.data import ContinueReq as Data_ContinueReq
from pcapkit.protocols.application.imap.data import ServerData as Data_ServerData
from pcapkit.protocols.application.imap.data import Status as Data_Status
from pcapkit.protocols.application.imap.data import StringLiteral as Data_StringLiteral
from pcapkit.protocols.application.imap.schema import IMAP as Schema_IMAP
from pcapkit.protocols.application.imap.schema import imap_kind, imap_split
from pcapkit.utilities import config
from pcapkit.utilities.compat import StrEnum, auto
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.lines import join_lines

if TYPE_CHECKING:
    from typing import Any, Iterable, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.tcp import TCP as AppType_TCP
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['IMAP']

#: The TCP port registry :meth:`IMAP.__index__` reads its port from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_TCP: 'ModuleDescriptor[AppType_TCP]' = ModuleDescriptor('pcapkit.const.reg.apptype.tcp', 'TCP')


class Type(EnumLookup, StrEnum):
    """IMAP message type.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`).

    """

    #: Command.
    COMMAND = auto()
    #: Status response, tagged or untagged.
    STATUS = auto()
    #: Server data, an untagged response other than a status response.
    SERVER_DATA = auto()
    #: Command continuation request.
    CONTINUE_REQ = auto()
    #: Client's continuation line.
    CONTINUATION = auto()


class Status(EnumLookup, StrEnum):
    """IMAP status (:rfc:`9051#section-7.1`), read case-insensitively.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`).

    """

    #: Success, tagged or untagged.
    OK = 'OK'
    #: Failure, tagged or untagged.
    NO = 'NO'
    #: Protocol error, tagged or untagged.
    BAD = 'BAD'
    #: Greeting of a connection already authenticated, untagged.
    PREAUTH = 'PREAUTH'
    #: Server closing the connection, untagged.
    BYE = 'BYE'


class LiteralType(EnumLookup, StrEnum):
    """IMAP literal type, as its announcement gives it.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`).

    """

    #: Synchronizing literal, ``{n}`` (:rfc:`9051#section-4.3`).
    SYNC = auto()
    #: Non-synchronizing literal, ``{n+}`` (:rfc:`7888#section-3`).
    NON_SYNC = auto()
    #: ``literal8``, ``~{n}``, which may hold NUL (:rfc:`9051#section-4.3.1`).
    LITERAL8 = auto()
    #: Non-synchronizing ``literal8``, ``~{n+}`` (:rfc:`7888#section-6`).
    LITERAL8_NON_SYNC = auto()


class IMAP(Application[Data_IMAP, Schema_IMAP],
           data=Data_IMAP, schema=Schema_IMAP):
    """This class implements the Internet Message Access Protocol, version
    4rev2 and version 4rev1.

    Every interaction is in lines ending with CRLF, and a line of a command or
    of server data that ends with a literal's announcement is followed by the
    literal's octets, by their count, and a line continuing it
    (:rfc:`9051#section-2.2`, :rfc:`9051#section-4.3`). As those octets may
    hold CRLF, a message is framed by the counts rather than cut into lines at
    each CRLF, as :func:`~pcapkit.utilities.lines.split_lines` cuts them for
    the other text protocols, and its lines are written by
    :func:`~pcapkit.utilities.lines.join_lines`. One segment carries no
    session state, so each layer is one such message, the first of these that
    opens the rest of the segment (see
    :func:`~pcapkit.protocols.application.imap.schema.imap_kind`):

    * a command continuation request, ``+`` and its text
      (:rfc:`9051#section-7.6`);
    * a status response, ``*`` or a tag, then ``OK``, ``NO``, ``BAD``,
      ``PREAUTH`` or ``BYE``, the last two untagged only, and its text
      (:rfc:`9051#section-7.1`);
    * server data, ``*``, a message number or count where one leads, and a
      response name with its arguments (:rfc:`9051#section-7`);
    * a command, a tag, the command name, which is read from
      :class:`~pcapkit.const.imap.command.Command`, and its arguments
      (:rfc:`9051#section-2.2.1`);
    * a client's continuation line, a response in Base64 or ``*`` to an
      ``AUTHENTICATE`` challenge (:rfc:`9051#section-6.2.2`), or the ``DONE``
      ending ``IDLE`` (:rfc:`9051#section-6.3.13`). A client sends one only
      after the server's continuation request, so one is read as the first
      layer of a segment alone.

    A further message in the segment is read as a further layer of this class,
    and octets that open no whole message, one cut inside a literal among them,
    are refused, so on a TCP port each such segment is kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. A literal whose octets
    would start where the segment ends is kept as pending, as a client sends a
    synchronizing literal's octets only after the server's continuation
    request; the octets in a later segment, alone, may read as commands, as
    only the session marks them. Arguments and literals are kept undecoded,
    as their grammar is each command's and response's own, and a message's
    body is the octets of a literal. A response code a status response's or a
    continuation request's text opens with is read into ``code``, from
    :class:`~pcapkit.const.imap.response_code.ResponseCode`, with its arguments
    (:rfc:`9051#section-7.1`). A message number or count is read into
    ``number``, an :class:`int`, and as received into ``raw_number``, written
    in its place, since the ``number`` leading ``EXISTS``
    (:rfc:`9051#section-9`) and ``RECENT`` (:rfc:`3501#section-9`) may have
    leading zeros. One with leading zeros before a name neither grammar gives
    a number opens no server data.

    The two versions are read by this one class. :rfc:`9051` obsoletes
    :rfc:`3501` and keeps its framing, adding commands, responses and
    ``literal8`` from extensions it folds in, widening a literal's octet count
    to 63 bits, and allowing UTF-8 text and an empty status text
    (:rfc:`9051#appendix-E`), and no octet names the version a message is
    sent in. So an element is read as the version defining it does, and a
    command or response :rfc:`9051` removed, such as ``LSUB``, is read too.

    A message that breaks one of these format and value rules warns on a parse
    and is refused on a construction, as :ref:`rfc-conformance` has it:

    * a NUL outside a ``literal8`` (:rfc:`9051#section-9`);
    * text that is not UTF-8, which is then kept as :class:`bytes`;
    * a non-synchronizing literal in server data (:rfc:`9051#section-4.3`,
      :rfc:`7888#section-3`);
    * no SP after a status or the ``+`` of a continuation request;
    * a literal of more than ``2 ** 63 - 1`` octets, or a message number or
      count of ``2 ** 32`` or more (:rfc:`9051#section-9`);
    * a number before ``EXPUNGE`` or ``FETCH`` that is zero or written with
      leading zeros, so no ``nz-number`` (:rfc:`9051#section-9`).

    That a non-synchronizing literal holds at most 4096 octets
    (:rfc:`9051#section-4.3`) is not checked, as the ``LITERAL+`` extension
    lifts it (:rfc:`7888#section-3`) and only the session's capabilities tell.
    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each rule
    is read and built silently, as ``dissect_imap`` in
    :file:`epan/dissectors/packet-imap.c` checks none of them.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Message Access Protocol"]':
        """Name of current protocol."""
        return 'Internet Message Access Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_IMAP':  # pylint: disable=unused-argument
        """Read Internet Message Access Protocol (IMAP).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the packet opens with no whole command or
                response; or, on a construction, if it breaks a format or
                value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a
                rule, once per offending field, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        split = imap_split(data)
        if split is None or split[2] != len(data):
            raise ProtocolError('IMAP: invalid packet format: no whole command or response')
        lines, literals, _ = split
        kind = imap_kind(lines[0])
        if kind == Type.CONTINUE_REQ:
            imap = self._read_continue_req(lines[0])  # type: Data_IMAP
        elif kind == Type.STATUS:
            imap = self._read_status(lines[0])
        elif kind == Type.SERVER_DATA:
            imap = self._read_server_data(lines, literals)
        elif kind == Type.COMMAND:
            imap = self._read_command(lines, literals)
        else:
            imap = self._read_continuation(lines[0])
        return self._decode_next_layer(imap, -1, length - len(data))

    def make(self, *,
             type: 'Optional[Type | str]' = None,  # pylint: disable=redefined-builtin
             tag: 'Optional[str | bytes | bytearray]' = None,
             cmmd: 'Optional[Enum_Command | str]' = None,
             raw_cmmd: 'Optional[bytes]' = None,
             status: 'Optional[Status | str]' = None,
             raw_status: 'Optional[bytes]' = None,
             number: 'Optional[int]' = None,
             raw_number: 'Optional[bytes]' = None,
             name: 'Optional[str | bytes | bytearray]' = None,
             args: 'Optional[str | bytes | bytearray]' = None,
             literals: 'Optional[Iterable[Data_StringLiteral | Mapping[str, Any] | tuple[Any, Any]]]' = None,
             text: 'Optional[str | bytes | bytearray]' = None,
             line: 'Optional[str | bytes | bytearray]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_IMAP':
        """Make (construct) packet data.

        A command takes ``tag``, ``cmmd``, ``raw_cmmd``, ``args`` and
        ``literals``; a status response ``status``, ``tag``, ``raw_status`` and
        ``text``; server data ``name``, ``number``, ``raw_number``, ``args`` and
        ``literals``; a
        command continuation request ``text``; and a client's continuation line
        ``line``. Each line is terminated with CRLF, and the octets are checked
        to read back as made.

        Args:
            type: Message type, a
                :class:`~pcapkit.protocols.application.imap.protocol.Type`
                member or its value; :obj:`None` takes it from the first of
                ``cmmd``, ``status``, ``name`` and ``line`` given, else a
                continuation request where ``text`` alone is.
            tag: Tag; :obj:`None` makes a status response untagged.
            cmmd: Command name, a :class:`str` (a
                :class:`~pcapkit.const.imap.command.Command` member is one).
            raw_cmmd: Command name as received, written in place of ``cmmd``
                when the two differ only in case (:rfc:`9051#section-9`).
            status: Status, a
                :class:`~pcapkit.protocols.application.imap.protocol.Status`
                member or its value, in any case.
            raw_status: Status as received, written in place of ``status``
                when the two differ only in case.
            number: Message number or count before the name; :obj:`None` for
                none.
            raw_number: Message number or count as received, written in place
                of ``number`` when it is ``number``'s digits with any leading
                zeros (:rfc:`9051#section-9`).
            name: Response name.
            args: Arguments, written after the name and a single SP, a
                literal's announcement included; :obj:`None` writes neither.
            literals: Literals in order, each a
                :class:`~pcapkit.protocols.application.imap.data.StringLiteral`,
                a mapping of its ``data`` and ``text``, or a ``(data, text)``
                pair: its octets, announced at the end of the line before, and
                the line after them, :obj:`None` for an empty one. The last may
                be pending, with ``data`` and ``text`` both :obj:`None`, or left
                out where the last line announces it.
            text: Text after the status, or the ``+``, and a single SP;
                :obj:`None` writes neither.
            line: The continuation line.
            payload: Octets after the message, e.g. a further message in the
                same segment.
            **kwargs: Arbitrary keyword arguments.

        A :obj:`str` is encoded as UTF-8, and :class:`bytes` are written
        verbatim.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is no message type, or none is given or
                inferred; if a keyword of another type is given; if ``number``
                is not a non-negative :class:`int`; or if the octets made would
                not read back as made. On a construction, :meth:`read` then
                refuses those breaking a format or value rule.

        """
        given = {key for key, value in (('tag', tag), ('cmmd', cmmd), ('raw_cmmd', raw_cmmd), ('status', status),
                                        ('raw_status', raw_status), ('number', number),
                                        ('raw_number', raw_number), ('name', name),
                                        ('args', args), ('literals', literals), ('text', text),
                                        ('line', line)) if value is not None}
        if type is not None:
            if not isinstance(type, str) or type not in Type._value2member_map_:  # pylint: disable=protected-access
                raise ProtocolError(f'IMAP: invalid packet type: {type!r}')
            kind = Type(type)
        elif cmmd is not None:
            kind = Type.COMMAND
        elif status is not None:
            kind = Type.STATUS
        elif name is not None:
            kind = Type.SERVER_DATA
        elif line is not None:
            kind = Type.CONTINUATION
        elif given == {'text'}:
            kind = Type.CONTINUE_REQ
        else:
            raise ProtocolError('IMAP: invalid packet type: give type, or one of cmmd, status, name, line and text')

        if kind == Type.CONTINUE_REQ and given <= {'text'}:
            data = self._make_continue_req(text)
        elif kind == Type.STATUS and given <= {'tag', 'status', 'raw_status', 'text'}:
            data = self._make_status(tag, status, raw_status, text)
        elif kind == Type.SERVER_DATA and given <= {'number', 'raw_number', 'name', 'args', 'literals'}:
            data = self._make_server_data(number, raw_number, name, args, literals)
        elif kind == Type.COMMAND and given <= {'tag', 'cmmd', 'raw_cmmd', 'args', 'literals'}:
            data = self._make_command(tag, cmmd, raw_cmmd, args, literals)
        elif kind == Type.CONTINUATION and given <= {'line'}:
            data = self._make_continuation(line)
        else:
            raise ProtocolError(f'IMAP: invalid keywords for {kind.value}: {sorted(given)!r}')
        return Schema_IMAP(data=data, payload=payload)

    ##########################################################################
    # Data models.
    ##########################################################################

    @classmethod
    def __index__(cls) -> 'int':  # type: ignore[override]
        """Numeral registry index of the protocol.

        Returns:
            Numeral registry index of the protocol in `IANA`_ service names and
            port numbers: TCP port 143, the port of
            :attr:`TCP.imap <pcapkit.const.reg.apptype.tcp.TCP.imap>` as an
            :class:`int`, which
            :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return int(_TCP.klass.imap)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IMAP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        kind = getattr(data, 'type', None)
        if kind == Type.CONTINUE_REQ:
            fields = ('text',)  # type: tuple[str, ...]
        elif kind == Type.STATUS:
            fields = ('tag', 'status', 'raw_status', 'text')
        elif kind == Type.SERVER_DATA:
            fields = ('number', 'raw_number', 'name', 'args', 'literals')
        elif kind == Type.COMMAND:
            fields = ('tag', 'cmmd', 'raw_cmmd', 'args', 'literals')
        elif kind == Type.CONTINUATION:
            fields = ('line',)
        else:
            fields = ()
        return {
            'type': kind,
            **{field: getattr(data, field, None) for field in fields},
            'payload': cls._make_payload(data),
        }

    def _read_continue_req(self, line: 'bytes') -> 'Data_ContinueReq':
        """Read ``line`` as a command continuation request.

        Args:
            line: The line, CRLF excluded.

        Returns:
            The continuation request.

        """
        raw = IMAP_CONTINUE_REQ.match(line).group('text')  # type: ignore[union-attr]
        if raw is None:
            nonconforming('IMAP: invalid continuation request: no SP after "+"', mimic=self._mimic())
        code, code_args = self._read_resp_code(raw)
        return Data_ContinueReq(
            type=Type.CONTINUE_REQ,
            text=None if raw is None else self._decode_text(raw),
            code=code,
            code_args=code_args,
        )

    def _make_continue_req(self, text: 'Optional[str | bytes | bytearray]') -> 'bytes':
        """Make a command continuation request.

        Args:
            text: Its text, :obj:`None` for none.

        Returns:
            The line, CRLF included.

        Raises:
            ProtocolError: If the line would not read back as made.

        """
        first = b'+' if text is None else b'+ ' + self._make_text(text)
        return self._make_message(Type.CONTINUE_REQ, first)

    def _read_status(self, line: 'bytes') -> 'Data_Status':
        """Read ``line`` as a status response.

        Args:
            line: The line, CRLF excluded.

        Returns:
            The status response.

        """
        match = IMAP_STATUS.match(line)
        tag, raw_status, raw = match.group('tag', 'status', 'text')  # type: ignore[union-attr]
        if raw is None:
            nonconforming(f'IMAP: invalid status response: no SP after {raw_status.decode("ascii")!r}',
                          mimic=self._mimic())
        code, code_args = self._read_resp_code(raw)
        return Data_Status(
            type=Type.STATUS,
            tag=None if tag == b'*' else tag.decode('ascii'),
            status=Status(raw_status.upper().decode('ascii')),
            raw_status=raw_status,
            text=None if raw is None else self._decode_text(raw),
            code=code,
            code_args=code_args,
        )

    def _make_status(self, tag: 'Optional[str | bytes | bytearray]', status: 'Optional[Status | str]',
                     raw_status: 'Optional[bytes]', text: 'Optional[str | bytes | bytearray]') -> 'bytes':
        """Make a status response.

        Args:
            tag: Tag, :obj:`None` for an untagged response.
            status: Status.
            raw_status: Status as received.
            text: Its text, :obj:`None` for none.

        Returns:
            The line, CRLF included.

        Raises:
            ProtocolError: If ``status`` is no status, ``tag`` is no tag, or the
                line would not read back as made.

        """
        if not isinstance(status, str) or status.upper() not in Status._value2member_map_:  # pylint: disable=protected-access
            raise ProtocolError(f'IMAP: invalid status: {status!r}')
        keyword = str(Status(status.upper()).value).encode('ascii')
        if isinstance(raw_status, bytes) and raw_status.upper() == keyword:
            keyword = raw_status
        sent = b'*' if tag is None else self._make_tag(tag)
        first = sent + b' ' + keyword + (b'' if text is None else b' ' + self._make_text(text))

        return self._make_message(Type.STATUS, first)

    def _read_server_data(self, lines: 'tuple[bytes, ...]', literals: 'tuple[Optional[bytes], ...]',
                          ) -> 'Data_ServerData':
        """Read ``lines`` and ``literals`` as server data.

        Args:
            lines: The message's lines, CRLF excluded.
            literals: The literals' octets, :obj:`None` for a pending one.

        Returns:
            The server data.

        Raises:
            ProtocolError: If its number has more digits, leading zeros aside,
                than an :class:`int` is read from.

        """
        match = IMAP_DATA.match(lines[0])
        number, name, raw = match.group('number', 'name', 'args')  # type: ignore[union-attr]
        try:
            value = None if number is None else int(number.lstrip(b'0') or b'0')
        except ValueError as error:
            raise ProtocolError(f'IMAP: invalid number: {len(number)} digits') from error
        if value is not None and value > IMAP_NUMBER_MAX:
            nonconforming(f'IMAP: invalid number: {value}', mimic=self._mimic())
        elif number is not None and number.startswith(b'0') and name.upper() in IMAP_NZ_NUMBER_NAMES:
            nonconforming(f'IMAP: invalid number: {number.decode("ascii")!r} before {name.decode("ascii")!r} '
                          'is not an nz-number', mimic=self._mimic())
        return Data_ServerData(
            type=Type.SERVER_DATA,
            number=value,
            raw_number=number,
            name=name.decode('ascii'),
            args=None if raw is None else self._decode_text(raw),
            literals=self._read_literals(lines, literals, server=True),
        )

    def _make_server_data(self, number: 'Optional[int]', raw_number: 'Optional[bytes]',
                          name: 'Optional[str | bytes | bytearray]', args: 'Optional[str | bytes | bytearray]',
                          literals: 'Optional[Iterable[Data_StringLiteral | Mapping[str, Any] | tuple[Any, Any]]]',
                          ) -> 'bytes':
        """Make server data.

        Args:
            number: Message number or count, :obj:`None` for none.
            raw_number: Message number or count as received, written in place
                of ``number`` when it is its digits with any leading zeros.
            name: Response name.
            args: Arguments, :obj:`None` for none.
            literals: Literals, :obj:`None` for none.

        Returns:
            The message, each line with its CRLF.

        Raises:
            ProtocolError: If ``number`` is not a non-negative :class:`int`,
                ``name`` is not given, or the message would not read back as
                made.

        """
        if number is not None and (not isinstance(number, int) or isinstance(number, bool) or number < 0):
            raise ProtocolError(f'IMAP: invalid number: must be a non-negative int, not {number!r}')
        if name is None:
            raise ProtocolError('IMAP: invalid server data: no name')
        try:
            digits = None if number is None else str(number).encode('ascii')
        except ValueError as error:
            bits = number.bit_length()  # type: ignore[union-attr]
            raise ProtocolError(f'IMAP: invalid number: {bits} bits') from error
        if digits is not None and isinstance(raw_number, bytes) and raw_number.isdigit() \
                and (raw_number.lstrip(b'0') or b'0') == digits:
            digits = raw_number
        count = b'' if digits is None else digits + b' '
        sent, params = self._make_text(name), None if args is None else self._make_text(args)
        first = b'* ' + count + sent + (b'' if params is None else b' ' + params)

        made = self._make_message(Type.SERVER_DATA, first, literals)
        match = IMAP_DATA.match(first)
        if match is None or (match.group('number'), match.group('name'), match.group('args')) \
                != (count[:-1] or None, sent, params):
            raise ProtocolError(f'IMAP: invalid server data: {first!r}')
        return made

    def _read_command(self, lines: 'tuple[bytes, ...]', literals: 'tuple[Optional[bytes], ...]') -> 'Data_Command':
        """Read ``lines`` and ``literals`` as a command.

        Args:
            lines: The message's lines, CRLF excluded.
            literals: The literals' octets, :obj:`None` for a pending one.

        Returns:
            The command.

        """
        match = IMAP_COMMAND.match(lines[0])
        raw_cmmd, raw = match.group('cmmd'), match.group('args')  # type: ignore[union-attr]
        return Data_Command(
            type=Type.COMMAND,
            tag=match.group('tag').decode('ascii'),  # type: ignore[union-attr]
            cmmd=Enum_Command(raw_cmmd.decode('ascii')),
            raw_cmmd=raw_cmmd,
            args=None if raw is None else self._decode_text(raw),
            literals=self._read_literals(lines, literals, server=False),
        )

    def _make_command(self, tag: 'Optional[str | bytes | bytearray]', cmmd: 'Optional[Enum_Command | str]',
                      raw_cmmd: 'Optional[bytes]', args: 'Optional[str | bytes | bytearray]',
                      literals: 'Optional[Iterable[Data_StringLiteral | Mapping[str, Any] | tuple[Any, Any]]]',
                      ) -> 'bytes':
        """Make a command.

        Args:
            tag: Tag.
            cmmd: Command name.
            raw_cmmd: Command name as received.
            args: Arguments, :obj:`None` for none.
            literals: Literals, :obj:`None` for none.

        Returns:
            The message, each line with its CRLF.

        Raises:
            ProtocolError: If ``tag`` is no tag, ``cmmd`` is not a
                :class:`str`, or the message would not read back as made,
                including as a status response.

        """
        if tag is None:
            raise ProtocolError('IMAP: invalid command: no tag')
        if not isinstance(cmmd, str):
            raise ProtocolError(f'IMAP: invalid command: must be a str, not {cmmd!r}')
        keyword = self._make_text(cmmd)
        if isinstance(raw_cmmd, bytes) and raw_cmmd.upper() == keyword.upper():
            keyword = raw_cmmd
        sent, params = self._make_tag(tag), None if args is None else self._make_text(args)
        first = sent + b' ' + keyword + (b'' if params is None else b' ' + params)

        made = self._make_message(Type.COMMAND, first, literals)
        match = IMAP_COMMAND.match(first)
        if match is None or (match.group('tag'), match.group('cmmd'), match.group('args')) != (sent, keyword, params):
            raise ProtocolError(f'IMAP: invalid command line: {first!r}')
        return made

    def _read_continuation(self, line: 'bytes') -> 'Data_Continuation':
        """Read ``line`` as a client's continuation line.

        Args:
            line: The line, CRLF excluded.

        Returns:
            The continuation line.

        """
        return Data_Continuation(
            type=Type.CONTINUATION,
            line=line.decode('ascii'),
        )

    def _make_continuation(self, line: 'Optional[str | bytes | bytearray]') -> 'bytes':
        """Make a client's continuation line.

        Args:
            line: The line.

        Returns:
            The line, CRLF included.

        Raises:
            ProtocolError: If ``line`` is not given, or the line would not read
                back as made.

        """
        if line is None:
            raise ProtocolError('IMAP: invalid continuation: no line')
        return self._make_message(Type.CONTINUATION, self._make_text(line))

    def _read_literals(self, lines: 'tuple[bytes, ...]', literals: 'tuple[Optional[bytes], ...]', *,
                       server: 'bool') -> 'tuple[Data_StringLiteral, ...]':
        """Read each literal of a message, and the line after it.

        Args:
            lines: The message's lines, CRLF excluded, each but the last
                announcing the literal after it.
            literals: The literals' octets, :obj:`None` for a pending one.
            server: Whether the message is server data, which a
                non-synchronizing literal MUST NOT be sent in
                (:rfc:`9051#section-4.3`).

        Returns:
            The literals.

        """
        items = []  # type: list[Data_StringLiteral]
        for index, octets in enumerate(literals):
            match = IMAP_LITERAL.search(lines[index])
            binary = match.group('binary') is not None  # type: ignore[union-attr]
            nonsync = match.group('nonsync') is not None  # type: ignore[union-attr]
            size = int(match.group('size'))  # type: ignore[union-attr]
            if size > IMAP_NUMBER64_MAX:
                nonconforming(f'IMAP: invalid literal octet count: {size}', mimic=self._mimic())
            if server and nonsync:
                nonconforming('IMAP: invalid literal: non-synchronizing literal in server data', mimic=self._mimic())
            if octets is not None and not binary and b'\x00' in octets:
                nonconforming('IMAP: invalid literal: null character outside literal8', mimic=self._mimic())
            if binary:
                kind = LiteralType.LITERAL8_NON_SYNC if nonsync else LiteralType.LITERAL8
            else:
                kind = LiteralType.NON_SYNC if nonsync else LiteralType.SYNC
            items.append(Data_StringLiteral(
                type=kind,
                size=size,
                data=octets,
                text=None if octets is None else self._decode_text(lines[index + 1]),
            ))
        return tuple(items)

    def _make_literals(self, literals: 'Optional[Iterable[Data_StringLiteral | Mapping[str, Any] | tuple[Any, Any]]]',
                       ) -> 'tuple[Optional[tuple[bytes, bytes]], ...]':
        """Check the literals of a message.

        Args:
            literals: Literals, :obj:`None` for none.

        Returns:
            Each literal's octets and the line after them, :obj:`None` for a
            pending one.

        Raises:
            ProtocolError: If ``literals`` is not an iterable of literals, a
                literal's octets are not :class:`bytes`, or one but the last is
                pending, or a pending one has a line after it.

        """
        if literals is None:
            return ()
        try:
            items = tuple(literals)
        except TypeError as error:
            raise ProtocolError(f'IMAP: invalid literals: must be an iterable, not {literals!r}') from error
        pairs = []  # type: list[Optional[tuple[bytes, bytes]]]
        for index, item in enumerate(items):
            if isinstance(item, Mapping):
                octets, text = item.get('data'), item.get('text')
            elif isinstance(item, tuple) and len(item) == 2:
                octets, text = item
            else:
                raise ProtocolError(f'IMAP: invalid literal: must be a mapping or a (data, text) pair, not {item!r}')
            if octets is None:
                if text is not None or index != len(items) - 1:
                    raise ProtocolError(f'IMAP: invalid literal: {item!r} is pending, so must be last and have no text')
                pairs.append(None)
            elif isinstance(octets, (bytes, bytearray)):
                pairs.append((bytes(octets), b'' if text is None else self._make_text(text)))
            else:
                raise ProtocolError(f'IMAP: invalid literal: data must be bytes or bytearray, not {octets!r}')
        return tuple(pairs)

    def _make_message(self, kind: 'Type', first: 'bytes',
                      literals: 'Optional[Iterable[Data_StringLiteral | Mapping[str, Any] | tuple[Any, Any]]]' = None,
                      ) -> 'bytes':
        """Make a message of ``first`` and ``literals``, checking that it reads back as made.

        Args:
            kind: Its type.
            first: Its first line, CRLF excluded.
            literals: Its literals, :obj:`None` for none.

        Returns:
            The message, each line with its CRLF.

        Raises:
            ProtocolError: If ``first`` opens no message of type ``kind``, or
                the lines would frame other literals, as where an announcement
                and the octets after it disagree.

        """
        pairs = self._make_literals(literals)
        sent = tuple(pair for pair in pairs if pair is not None)
        # each literal's octets go before the line continuing the message, which
        # join_lines() terminates as it does every line
        made = join_lines((first,)) + b''.join(octets + join_lines((text,)) for octets, text in sent)
        expected = tuple(None if pair is None else pair[0] for pair in pairs)
        split = imap_split(made)
        if imap_kind(first) != kind or split is None or split[2] != len(made) \
                or split[0] != (first, *(text for _, text in sent)) \
                or not (split[1] == expected or None not in expected and split[1] == (*expected, None)):
            raise ProtocolError(f'IMAP: invalid {kind.value}: {made!r}')
        return made

    def _read_resp_code(self, text: 'Optional[bytes]') -> 'tuple[Optional[Enum_ResponseCode], Optional[str]]':
        """Read the response code ``text`` opens with.

        Args:
            text: Text of a status response or a continuation request,
                :obj:`None` for none.

        Returns:
            The response code and its arguments, each :obj:`None` where there
            is none.

        """
        if text is None or (match := IMAP_RESP_CODE.match(text)) is None:
            return None, None
        args = match.group('args')
        return Enum_ResponseCode(match.group('code').decode('ascii')), None if args is None else args.decode('ascii')

    def _decode_text(self, text: 'bytes') -> 'str | bytes':
        """Read a line's text, keeping octets that are not UTF-8 as :class:`bytes`.

        Args:
            text: Octets of the text.

        Returns:
            The text decoded, or ``text`` itself if it is not UTF-8.

        """
        if b'\x00' in text:
            nonconforming('IMAP: invalid text: null character', mimic=self._mimic())
        try:
            return text.decode('utf-8')
        except UnicodeDecodeError:
            nonconforming('IMAP: invalid text: not UTF-8', mimic=self._mimic())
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
            raise ProtocolError(f'IMAP: invalid text: must be a str, bytes or bytearray, not {text!r}')
        try:
            return text.encode('utf-8')
        except UnicodeError as error:
            raise ProtocolError(f'IMAP: cannot encode {text!r} as UTF-8') from error

    def _make_tag(self, tag: 'str | bytes | bytearray') -> 'bytes':
        """Encode a tag.

        Args:
            tag: The tag.

        Returns:
            The octets of the tag.

        Raises:
            ProtocolError: If ``tag`` is no tag
                (:data:`~pcapkit.protocols.application.imap.const.IMAP_TAG`).

        """
        sent = self._make_text(tag)
        if IMAP_TAG.match(sent) is None:
            raise ProtocolError(f'IMAP: invalid tag: {tag!r}')
        return sent

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor: a further message, or the rest undissected.

        A TCP segment may carry several messages, as server data and the status
        response completing a command. So the ``-1`` remainder is dissected as
        this class when a whole message other than a client's continuation line
        opens it (see
        :func:`~pcapkit.protocols.application.imap.schema.imap_split`), and is
        otherwise kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
        :meth:`Application._import_next_layer
        <pcapkit.protocols.application.application.Application._import_next_layer>`
        keeps it.

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the segment) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further message, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        """
        rest = self._get_payload()[:length]
        if proto == -1 and not self._sigterm and (split := imap_split(rest)) is not None \
                and imap_kind(split[0][0]) != Type.CONTINUATION:
            return self._import_next_message(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super()._import_next_layer(proto, length, packet=packet)

    @beholder  # type: ignore[arg-type]
    def _import_next_message(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                             packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import the further message :meth:`_import_next_layer` found.

        Arguments:
            proto: next layer protocol index, the ``-1`` sentinel
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class, or of :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            carrying the parser's ``error`` when
            :func:`~pcapkit.corekit.decorators.beholder` replaces a message that
            fails to parse.

        """
        file_ = self._get_payload()
        return self._parse_next_layer(type(self), file_, len(file_) if length is None else length,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx)

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'``, as ``dissect_imap`` in
            :file:`epan/dissectors/packet-imap.c` checks none of the rules;
            :obj:`None` otherwise, since neither DPKT nor Scapy dissects IMAP.

        """
        return 'accept' if config.MIMIC == 'wireshark' else None
