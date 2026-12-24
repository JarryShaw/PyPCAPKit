# -*- coding: utf-8 -*-
r"""HTTP/1.* - Hypertext Transfer Protocol
============================================

.. module:: pcapkit.protocols.application.httpv1.protocol

:mod:`pcapkit.protocols.application.httpv1.protocol` holds
:class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`, the extractor for
the Hypertext Transfer Protocol (HTTP/1.*) [*]_, and its
:class:`~pcapkit.protocols.application.httpv1.protocol.Type` enumeration. An
HTTP/1.* message is:

.. code-block:: text

   METHOD URL HTTP/VERSION\r\n :==: REQUEST LINE
   <key> : <value>\r\n         :==: REQUEST HEADER
   ............  (Ellipsis)    :==: REQUEST HEADER
   \r\n                        :==: REQUEST SEPARATOR
   <body>                      :==: REQUEST BODY (optional)

   HTTP/VERSION CODE DESP \r\n :==: RESPONSE LINE
   <key> : <value>\r\n         :==: RESPONSE HEADER
   ............  (Ellipsis)    :==: RESPONSE HEADER
   \r\n                        :==: RESPONSE SEPARATOR
   <body>                      :==: RESPONSE BODY (optional)

.. [*] https://en.wikipedia.org/wiki/Hypertext_Transfer_Protocol

.. versionchanged:: 1.5.0

   A message rebuilds byte for byte: the whitespace of the start line and
   header lines, and octets in them that are not UTF-8, are kept as captured
   rather than normalised or re-encoded (:issue:`1241`, :issue:`1302`,
   :issue:`1333`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.application.httpv1.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`,
   after its module (:issue:`2529`).

"""
import re
from typing import TYPE_CHECKING, cast

from pcapkit.const.http.method import Method as Enum_Method
from pcapkit.const.http.status_code import StatusCode as Enum_StatusCode
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.application.http.const import (_HTTP2_PREFACE_HEADER, _RE_METHOD, _RE_STATUS,
                                                      _RE_TOKEN, _RE_VERSION, _RE_WIRESHARK_TOKEN)
from pcapkit.protocols.application.http.protocol import HTTP as HTTPBase
from pcapkit.protocols.application.httpv1.data import Header as Data_Header
from pcapkit.protocols.application.httpv1.data import HTTPv1 as Data_HTTP
from pcapkit.protocols.application.httpv1.data import RequestHeader as Data_RequestHeader
from pcapkit.protocols.application.httpv1.data import ResponseHeader as Data_ResponseHeader
from pcapkit.protocols.application.httpv1.schema import HTTPv1 as Schema_HTTP
from pcapkit.utilities.chardet import detect
from pcapkit.utilities.compat import StrEnum, auto
from pcapkit.utilities.conformance import Rule, Rules
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Optional, Sequence

    from typing_extensions import Literal


__all__ = ['HTTPv1']

# NOTE: The start-line patterns and ``_HTTP2_PREFACE_HEADER`` come from
# ``http.py``, so ``test_start_line`` there and this parser agree.


def _wireshark_leading(line: 'bytes') -> 'bool':
    """Whether Wireshark accepts a whitespace-led line after the start line.

    Args:
        line: The line, CRLF excluded.

    Returns:
        :data:`False` for one with a colon, whose name ``process_header`` reports as
        ``ei_http_bad_header_name``, as the RFC has it, and :data:`True` for one with
        none, at which ``dissect_http_message`` ends the field section silently
        (:file:`dissectors/packet-http.c`).

    """
    return b':' not in line.split(b'\r\n', 1)[0]


def _wireshark_name(line: 'bytes') -> 'bool':
    """Whether Wireshark accepts a field line whose name is no token.

    Args:
        line: The field line, CRLF excluded.

    Returns:
        :data:`True` for a name ``valid_header_name`` accepts, and :data:`False` for
        one it reports as ``ei_http_bad_header_name`` (:file:`dissectors/packet-http.c`).

    """
    return _RE_WIRESHARK_TOKEN.match(line.split(b':', 1)[0]) is not None


def _wireshark_value(line: 'bytes') -> 'bool':
    """Whether Wireshark accepts a field line whose value holds a CR, LF or NUL.

    Args:
        line: The field line, CRLF excluded.

    Returns:
        :data:`False` for a NUL before any CR or LF, which
        ``detect_trailing_stray_characters`` reports as
        ``ei_string_trailing_characters`` in the line ``process_header`` adds, and
        :data:`True` otherwise, as ``tvb_find_line_end`` ends the line silently at a CR
        or LF (:file:`dissectors/packet-http.c`, :file:`proto.c`, :file:`tvbuff.c`).

    """
    head = re.split(rb'[\r\n]', line, maxsplit=1)[0]
    return b'\x00' not in head.partition(b':')[2]


def _dpkt_refuses(line: 'bytes') -> 'bool':
    """Whether dpkt refuses a line of the field section.

    Args:
        line: The line, CRLF excluded.

    Returns:
        :data:`True` where ``parse_headers``, reading the line to each LF, stripped,
        meets one whose text before its first colon is not one word, before an empty
        one ends its field section; :data:`False` otherwise (:file:`dpkt/http.py`).

    """
    for part in line.split(b'\n'):
        text = part.strip().decode('ascii', 'ignore')
        if not text:
            break
        if len(text.split(':', 1)[0].split()) != 1:
            return True
    return False


class Type(EnumLookup, StrEnum):
    """HTTP packet type.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`). The class defines
    neither ``get`` nor ``_missing_`` of its own.

    """

    #: Request packet.
    REQUEST = auto()
    #: Response packet.
    RESPONSE = auto()


class HTTPv1(HTTPBase[Data_HTTP, Schema_HTTP],
           data=Data_HTTP, schema=Schema_HTTP):
    """This class implements Hypertext Transfer Protocol (HTTP/1.*).

    .. versionchanged:: 1.6.0

       ``status`` of :meth:`make` takes a
       :class:`~pcapkit.const.http.status_code.StatusCode` member or an
       :class:`int` code, resolved with its ``get``, so a code given with no
       ``message`` writes its member's message, as the member does; a name, a
       :obj:`bool`, or a code past ``999`` raises
       :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
       resolving against the enumeration or writing more than three digits
       (:issue:`2594`).

    .. versionremoved:: 1.6.0

       The ``status_default``, ``status_namespace`` and ``status_reversed``
       arguments of :meth:`make`; resolve a name with
       :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
       (:issue:`2594`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Type: Type of HTTP receipt.
    _receipt: 'Type'

    #: What each engine does where a message breaks a rule of :rfc:`9112` or
    #: :rfc:`9110` this class reads past, as :attr:`HTTP._mimic
    #: <pcapkit.protocols.application.http.protocol.HTTP._mimic>` describes and
    #: :ref:`mimic-mode-httpv1` lists (:issue:`3273`). Each predicate is given the line.
    _mimic = Rules(
        # Whitespace between the start line and the first field (RFC 9112, section 2.2).
        Rule('leading', 'scapy', 'accept'),
        Rule('leading', 'wireshark', 'accept', when=_wireshark_leading),
        Rule('leading', 'dpkt', 'refuse', when=_dpkt_refuses),
        Rule('leading', 'dpkt', 'accept'),
        # A field line with no colon (RFC 9112, section 5).
        Rule('colon', ('wireshark', 'scapy'), 'accept'),
        Rule('colon', 'dpkt', 'refuse', when=_dpkt_refuses),
        Rule('colon', 'dpkt', 'accept'),
        # A field name that is no token (RFC 9110, section 5.1), as with whitespace
        # before the colon (RFC 9112, section 5.1).
        Rule('name', 'scapy', 'accept'),
        Rule('name', 'wireshark', 'accept', when=_wireshark_name),
        Rule('name', 'dpkt', 'refuse', when=_dpkt_refuses),
        Rule('name', 'dpkt', 'accept'),
        # A CR, LF or NUL in a field value (RFC 9110, section 5.5).
        Rule('value', 'scapy', 'accept'),
        Rule('value', 'wireshark', 'accept', when=_wireshark_value),
        Rule('value', 'dpkt', 'refuse', when=_dpkt_refuses),
        Rule('value', 'dpkt', 'accept'),
        # A status code outside 100 to 599 (RFC 9110, section 15).
        Rule('status', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    )

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def alias(self) -> 'Literal["HTTP/1.x", "HTTP/0.9", "HTTP/1.0", "HTTP/1.1"]':
        """Acronym of current protocol, by the version read; before, ``'HTTP/1.x'``,
        as :rfc:`9112#section-2.3` names the family.

        .. versionchanged:: 1.12.0

           Readable before a message is read (:issue:`3719`).

        """
        try:
            version = self.version
        except AttributeError:
            return 'HTTP/1.x'
        return f'HTTP/{version}'  # type: ignore[return-value]

    @property
    def version(self) -> 'Literal["0.9", "1.0", "1.1"]':
        """Version of current protocol."""
        return self._info.receipt.version  # type: ignore[attr-defined]

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_HTTP':  # pylint: disable=unused-argument
        """Read Hypertext Transfer Protocol (HTTP/1.*).

        Structure of HTTP/1.* packet [:rfc:`7230`]:

        .. code-block:: text

           HTTP-message    :==:    start-line
                                   *( header-field CRLF )
                                   CRLF
                                   [ message-body ]


        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the packet is malformed, or as
                :meth:`_read_http_header` refuses a message that breaks a rule
                of :rfc:`9112` or :rfc:`9110`.

        Warns:
            ProtocolWarning: As :meth:`_read_http_header` reports such a
                message.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        packet = schema.data

        # NOTE: Unpacking short with no header/body separator raises ``ProtocolError``,
        # the only error ``HTTP._guess_version`` falls through to its HTTP/2 arm on.
        try:
            header, body = packet.split(b'\r\n\r\n', maxsplit=1)
        except ValueError as error:
            raise ProtocolError('HTTP: invalid format') from error

        header_line, header_unpacked = self._read_http_header(header)
        body_unpacked = self._read_http_body(body, headers=header_unpacked) or None

        http = Data_HTTP(
            receipt=header_line,
            header=header_unpacked,
            body=body_unpacked,
            raw_header=self._split_field_lines(header.partition(b'\r\n')[2]),
        )
        self._receipt = header_line.type
        self._version = header_line.version  # type: ignore[attr-defined]
        self._length = len(header)

        return http

    def make(self, *,  # type: ignore[override]
             http_version: 'Literal["0.9", "1.0", "1.1", b"0.9", b"1.0", b"1.1"]' = '1.1',
             method: 'Optional[Enum_Method | str | bytes]' = None,
             uri: 'Optional[str | bytes]' = None,
             status: 'Optional[Enum_StatusCode | int]' = None,
             message: 'Optional[str | bytes]' = None,
             headers: 'Optional[OrderedMultiDict[str, str]]' = None,
             body: 'bytes' = b'',
             charset: 'Optional[str]' = None,
             raw_line: 'Optional[bytes]' = None,
             raw_header: 'Sequence[bytes]' = (),
             **kwargs: 'Any') -> 'Schema_HTTP':
        """Make (construct) packet data.

        The start line and the field lines are built from the parsed values
        with single SPs, ``name: value`` and UTF-8 field values. ``raw_line``
        is written in place of the start line, and each ``raw_header`` entry in
        place of the header field at the same position, whenever reading it
        back gives the same values -- so a message rebuilds byte for byte,
        whitespace, ``obs-fold`` and field-value charset included, while a
        value that has been changed is written from the change. Field lines
        are matched to ``headers`` by content and in order, so adding or
        removing a field leaves the others as received.

        Args:
            http_version: HTTP version.
            method: HTTP method.
            uri: HTTP request URI.
            status: HTTP status code.
            message: HTTP status message; if not given, the message
                :class:`~pcapkit.const.http.status_code.StatusCode` gives
                ``status``.
            headers: HTTP headers.
            body: HTTP body.
            charset: Encoding for a :obj:`str` request URI or status message,
                **UTF-8** if not given.
            raw_line: HTTP start line as received, CRLF excluded.
            raw_header: HTTP field lines as received, CRLF excluded, one per
                header field and in the order of ``headers``, with each line
                of the field section that is no field line in its place, as
                :meth:`read` keeps it. Such a line is written back there, a
                whitespace-led one only directly after the start line, where it
                was read (:issue:`3273`).
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If the values are neither a request's nor a
                response's, if they are a request's and ``uri`` is
                :obj:`None`, or if ``raw_line`` or a ``raw_header`` entry that
                reads back as the given values carries a CR or LF that the
                values do not (other than the CRLF of an ``obs-fold``), or if
                ``status`` is a name, a :obj:`bool`, or a member or code that
                is not three decimal digits.

        """
        header_line = self._make_start_line(http_version, method=method, uri=uri, status=status,
                                            message=message, charset=charset)
        if raw_line is not None:
            try:
                received = self._read_start_line(raw_line)
            except ProtocolError:
                pass
            else:
                if self._make_start_line(received.version,  # type: ignore[attr-defined]
                                         method=getattr(received, 'method', None),
                                         uri=getattr(received, 'uri', None),
                                         status=getattr(received, 'status', None),
                                         message=getattr(received, 'message', None),
                                         charset=received.charset) == header_line:  # type: ignore[attr-defined]
                    text = getattr(received, 'uri', getattr(received, 'message', ''))  # type: str
                    self._check_raw(raw_line, text, fold=False)
                    header_line = raw_line + b'\r\n'

        # NOTE: Field lines are matched to the header fields by content, in order, not by
        # position, so adding or removing a field leaves the lines around it as received.
        received_fields = [self._read_field_line(raw_field) for raw_field in raw_header]

        # NOTE: A whitespace-led line goes where it was read, after the start line, or it
        # would fold into the field before it (#3273).
        start = 0
        while start < len(raw_header) and self._kept_line(raw_header[start], lead=True):
            start += 1
        header_fields = [raw + b'\r\n' for raw in raw_header[:start]]
        for key, value in headers.items(multi=True) if headers is not None else ():
            for index in range(start, len(received_fields)):
                if received_fields[index] == (key, value):
                    header_fields.extend(raw_header[at] + b'\r\n' for at in range(start, index)
                                         if received_fields[at] is None and self._kept_line(raw_header[at]))
                    self._check_raw(raw_header[index], key, value, fold=True)
                    header_fields.append(raw_header[index] + b'\r\n')
                    start = index + 1
                    break
            else:
                header_fields.append(b'%s: %s\r\n' % (key.encode(), value.encode()))
        header_fields.extend(raw_header[at] + b'\r\n' for at in range(start, len(raw_header))
                             if received_fields[at] is None and self._kept_line(raw_header[at]))

        return Schema_HTTP(
            data=header_line + b''.join(header_fields) + b'\r\n' + body,
        )

    @classmethod
    def id(cls) -> 'tuple[Literal["HTTP/1"]]':  # type: ignore[override]
        """Index ID of the protocol.

        :rfc:`9112` names the protocol ``HTTP/1.1``. This class also reads
        messages declaring HTTP/1.0 or HTTP/0.9, so its name carries the major
        version alone, and :attr:`alias` the exact one.

        Returns:
            Index ID of the protocol.

        .. versionchanged:: 1.6.0

           ``('HTTP/1',)``, narrowed to this class, where it was
           ``('HTTP', 'HTTPv1')`` (:issue:`2524`).

        """
        return ('HTTP/1',)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_HTTP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        # NOTE: ``read`` records an empty body as :obj:`None`, the public ``info.body``;
        # ``make`` concatenates ``bytes``, so ``None`` is translated back here (#1050).
        return {
            'http_version': data.receipt.version,  # type: ignore[attr-defined]
            'method': getattr(data.receipt, 'method', None),
            'uri': getattr(data.receipt, 'uri', None),
            'status': getattr(data.receipt, 'status', None),
            'message': getattr(data.receipt, 'message', None),
            'headers': data.header,
            'body': b'' if data.body is None else data.body,
            'charset': getattr(data.receipt, 'charset', None),
            'raw_line': getattr(data.receipt, 'raw_line', None),
            'raw_header': getattr(data, 'raw_header', ()),
        }

    def _read_http_header(self, header: 'bytes') -> 'tuple[Data_Header, OrderedMultiDict[str, str]]':
        """Read HTTP/1.* header.

        Structure of HTTP/1.* header [:rfc:`7230`]:

        .. code-block:: text

           start-line      :==:    request-line / status-line
           request-line    :==:    method SP request-target SP HTTP-version CRLF
           status-line     :==:    HTTP-version SP status-code SP reason-phrase CRLF
           header-field    :==:    field-name ":" OWS field-value OWS

        Args:
            header: HTTP header data.

        Returns:
            Parsed packet data. A line of the field section that is no field
            line is left out of the header fields, and kept in ``raw_header``.

        Raises:
            ProtocolError: If the packet is malformed, or where
                :func:`~pcapkit.utilities.conformance.nonconforming` refuses a
                message that breaks a rule below, as on a construction.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a status code outside
                100 to 599 (:rfc:`9110#section-15`), and as
                :meth:`_check_field_line` reports a line.

        .. versionchanged:: 1.10.0

           A whitespace-led line after the start line, or a field line with no
           colon, is read on, left out of the header fields and warned of,
           where it was refused (:issue:`3273`).

        """
        # NOTE: A header with no CRLF is a bare start line (RFC 9112, section 2.1), so the
        # HTTP/2 preface's ``PRI * HTTP/2.0`` is refused by name, or it parses as a request.
        if header == _HTTP2_PREFACE_HEADER:
            raise ProtocolError('HTTP: invalid format')
        startline, _, headerfield = header.partition(b'\r\n')
        header_line = self._read_start_line(startline)
        status = getattr(header_line, 'status', None)
        if status is not None and not 100 <= int(status) <= 599:
            self._conform('status', f'HTTP: invalid status code: {int(status):03d}')

        header_fields = OrderedMultiDict()  # type: OrderedMultiDict[str, str]
        for raw_field in self._split_field_lines(headerfield):
            if self._check_field_line(raw_field):
                header_fields.add(*cast('tuple[str, str]', self._read_field_line(raw_field)))

        return header_line, header_fields

    def _read_http_body(self, body: 'bytes', *,
                        headers: 'OrderedMultiDict[str, str]') -> 'Any':
        """Read HTTP/1.* body.

        Args:
            body: HTTP body data.
            headers: HTTP header fields.

        Returns:
            Raw HTTP body.

        """
        return body

    @staticmethod
    def _split_field_lines(headerfield: 'bytes') -> 'tuple[bytes, ...]':
        """Split the field lines of an HTTP/1.* header.

        Args:
            headerfield: The header after its start line and that line's CRLF.

        Returns:
            One field line per header field, as received and CRLF excluded, with
            each line that is no field line in its place. The whitespace-led
            lines before the first other one are one such line.

        .. versionchanged:: 1.10.0

           Whitespace-led lines directly after the start line are one line,
           where they were refused (:issue:`3273`).

        """
        # NOTE: A line led by SP or HTAB continues the one before (``obs-fold``, RFC 9112, section
        # 5.2); with none, it and those after it are one line to ignore (RFC 9112, section 2.2).
        raw_fields = []  # type: list[bytes]
        for line in headerfield.split(b'\r\n') if headerfield else ():
            if line.startswith((b' ', b'\t')) and raw_fields:
                raw_fields[-1] += b'\r\n' + line
                continue
            raw_fields.append(line)
        return tuple(raw_fields)

    def _read_start_line(self, startline: 'bytes') -> 'Data_Header':
        """Read an HTTP/1.* start line.

        Args:
            startline: Start line as received, CRLF excluded.

        Returns:
            Parsed start line.

        Raises:
            ProtocolError: If the line is neither a request line nor a status
                line.

        """
        # NOTE: Short for fewer than three tokens; ``ProtocolError`` for the
        # reason ``read`` gives.
        try:
            para1, para2, para3 = re.split(rb'\s+', startline, maxsplit=2)
        except ValueError as error:
            raise ProtocolError('HTTP: invalid format') from error

        if TYPE_CHECKING:
            header_line: 'Data_Header'

        match1 = re.match(_RE_METHOD, para1)
        match2 = re.match(_RE_VERSION, para3)
        match3 = re.match(_RE_VERSION, para1)
        match4 = re.match(_RE_STATUS, para2)
        if match1 and match2:
            uri, charset = self._decode_text(para2)
            header_line = Data_RequestHeader(
                type=Type.REQUEST,
                method=Enum_Method.get(self.decode(match1.group('method'))),
                uri=uri,
                version=self.decode(match2.group('version')),
                charset=charset,
                raw_line=startline,
            )
        elif match3 and match4:
            message, charset = self._decode_text(para3)
            header_line = Data_ResponseHeader(
                type=Type.RESPONSE,
                version=self.decode(match3.group('version')),
                status=Enum_StatusCode.get(int(para2)),
                message=message,
                charset=charset,
                raw_line=startline,
            )
        else:
            raise ProtocolError('HTTP: invalid format')
        return header_line

    def _make_start_line(self, http_version: 'str | bytes', *,
                         method: 'Optional[Enum_Method | str | bytes]' = None,
                         uri: 'Optional[str | bytes]' = None,
                         status: 'Optional[Enum_StatusCode | int]' = None,
                         message: 'Optional[str | bytes]' = None,
                         charset: 'Optional[str]' = None) -> 'bytes':
        """Make an HTTP/1.* start line from its values.

        Args:
            http_version: HTTP version.
            method: HTTP method.
            uri: HTTP request URI.
            status: HTTP status code.
            message: HTTP status message; if not given, the message
                :class:`~pcapkit.const.http.status_code.StatusCode` gives
                ``status``.
            charset: Encoding for a :obj:`str` request URI or status message,
                **UTF-8** if not given.

        Returns:
            The start line, CRLF included.

        Raises:
            ProtocolError: If the values are neither a request's nor a
                response's, if they are a request's and ``uri`` is
                :obj:`None`, or if ``status`` is a name, a :obj:`bool`, or a
                member or code that is not three decimal digits.

        """
        version = http_version.encode() if isinstance(http_version, str) else http_version
        if method is not None and status is None:
            if uri is None:
                raise ProtocolError('HTTP: invalid start line: a request needs a URI')

            if isinstance(method, Enum_Method):
                meth = method.value.encode()
            elif isinstance(method, bytes):
                meth = method
            elif isinstance(method, str):
                meth = method.encode()
            else:
                meth = method.value.encode()
            uri_val = uri.encode(charset or 'utf-8') if isinstance(uri, str) else uri

            header_line = b'%s %s HTTP/%s\r\n' % (meth, uri_val, version)
        elif method is None and status is not None:
            # NOTE: 10 bits cover the three decimal digits of a status code (RFC
            # 9112, section 4); 1000 to 1023 are past them, so refused here.
            status_code = self._make_index(status, Enum_StatusCode, bits=10, name='status code',
                                           alias='HTTP')
            if int(status_code) > 999:
                raise ProtocolError(f'HTTP: invalid status code: {status!r}')

            if message is None:
                msg = getattr(status_code, 'message', '').encode()
            else:
                msg = message.encode(charset or 'utf-8') if isinstance(message, str) else message

            # status-code is 3DIGIT (RFC 9112, section 4), so keep a leading zero
            header_line = b'HTTP/%s %03d %s\r\n' % (version, int(status_code), msg)
        else:
            raise ProtocolError('HTTP: invalid start line: must have either a method or a status, '
                                f'not method={method!r} and status={status!r}')
        return header_line

    @staticmethod
    def _check_raw(raw: 'bytes', *values: 'str', fold: 'bool') -> 'None':
        """Refuse a raw line that would write a line break its values lack.

        Reading a line back strips the whitespace around its tokens, and that
        includes a lone CR or LF, so a raw line can read back as values that
        carry no line break while writing one to the wire.

        Args:
            raw: Raw start line or field line, CRLF excluded.
            *values: The values ``raw`` reads back as.
            fold: Whether the CRLF of an ``obs-fold``, followed by SP or HTAB,
                is allowed in ``raw``.

        Raises:
            ProtocolError: If ``raw`` carries a CR or LF that ``values`` do not.

        """
        if fold:
            raw = re.sub(rb'\r\n(?=[ \t])', b'', raw)
        for char in ('\r', '\n'):
            if raw.count(char.encode()) != sum(value.count(char) for value in values):
                raise ProtocolError('HTTP: raw line carries a CR or LF its values do not')

    def _read_field_line(self, line: 'bytes') -> 'Optional[tuple[str, str]]':
        """Read one HTTP/1.* field line.

        Args:
            line: Field line as received, CRLF excluded, with any ``obs-fold``
                continuations still in it.

        Returns:
            The field name and the field value, the latter unfolded, both
            without the SP and HTAB around them; :data:`None` for a line that is
            no field line, as :meth:`_split_field_line` tells.

        .. versionchanged:: 1.10.0

           :data:`None` for a line that is no field line, where it raised
           :exc:`~pcapkit.utilities.exceptions.ProtocolError`, and only the SP
           and HTAB of ``OWS`` (:rfc:`9110#section-5.6.3`) are stripped, so a
           bare CR at the end of a value is kept for the rebuild (:issue:`3273`).

        """
        split = self._split_field_line(line)
        if split is None:
            return None
        name, value = split
        return self.decode(name.strip(b' \t')), self.decode(value.strip(b' \t'))

    @staticmethod
    def _kept_line(raw: 'bytes', *, lead: 'bool' = False) -> 'bool':
        """Whether :meth:`make` writes back a line that is no field line.

        Args:
            raw: A ``raw_header`` entry that reads back as no field.
            lead: Whether ``raw`` is to go directly after the start line.

        Returns:
            Whether ``raw`` is one :meth:`read` could keep there: not empty, led
            by whitespace where ``lead`` alone, and with every CRLF in it an
            ``obs-fold``'s.

        """
        return bool(raw) and raw.startswith((b' ', b'\t')) is lead and not re.search(rb'\r\n(?![ \t])', raw)

    def _check_field_line(self, line: 'bytes') -> 'bool':
        """Report a line of the field section that breaks a rule of :rfc:`9112` or
        :rfc:`9110`, and tell whether it is a field line.

        Args:
            line: The line as received, CRLF excluded and ``obs-fold``
                continuations kept.

        Returns:
            Whether the line is a field line, which a whitespace-led line after
            the start line (:rfc:`9112#section-2.2`) or one with no colon
            (:rfc:`9112#section-5`) is not.

        Raises:
            ProtocolError: Where
                :func:`~pcapkit.utilities.conformance.nonconforming` refuses
                the line.

        Warns:
            ProtocolWarning: For such a line, a field name that is no token, as
                with whitespace before the colon (:rfc:`9112#section-5.1`,
                :rfc:`9110#section-5.1`), or a CR, LF or NUL in a field value
                (:rfc:`9110#section-5.5`).

        .. versionadded:: 1.10.0

        """
        split = self._split_field_line(line)
        if split is None:
            if line.startswith((b' ', b'\t')):
                self._conform('leading', f'HTTP: whitespace before the first field line: {line!r}', line)
            else:
                self._conform('colon', f'HTTP: field line with no colon: {line!r}', line)
            return False

        name, value = split
        if not _RE_TOKEN.match(name):
            self._conform('name', f'HTTP: invalid field name: {name!r}', line)
        if re.search(rb'[\r\n\x00]', value.strip(b' \t')):
            self._conform('value', f'HTTP: CR, LF or NUL in the value of field {name!r}', line)
        return True

    @staticmethod
    def _split_field_line(line: 'bytes') -> 'Optional[tuple[bytes, bytes]]':
        """Split one HTTP/1.* field line at its colon.

        Args:
            line: Field line as received, CRLF excluded, with any ``obs-fold``
                continuations still in it.

        Returns:
            The field name as received and the field value unfolded; :data:`None`
            for a line led by whitespace, with a CRLF that is no ``obs-fold``'s,
            or with no colon, which is no field line.

        .. versionadded:: 1.10.0

        """
        if line.startswith((b' ', b'\t')):
            return None
        # NOTE: The whole ``obs-fold = OWS CRLF RWS`` becomes one space (RFC
        # 9112, section 5.2), so the OWS before the CRLF is stripped too.
        field, *continuations = line.split(b'\r\n')
        for continuation in continuations:
            if not continuation.startswith((b' ', b'\t')):
                return None
            field = field.rstrip(b' \t') + b' ' + continuation.strip(b' \t')

        name, colon, value = field.partition(b':')
        return (name, value) if colon else None

    def _decode_text(self, text: 'bytes') -> 'tuple[str, Optional[str]]':
        """Decode start-line text, recording how to encode it back.

        The text is decoded by :meth:`self.decode
        <pcapkit.protocols.protocol.Protocol.decode>`. Where the result does
        not encode back to ``text`` as UTF-8 -- which :meth:`make` uses by
        default -- the detected charset is returned with it, or ``'latin-1'``
        (decoding again) if that does not reproduce ``text`` either, so that the
        original octets survive a rebuild.

        Args:
            text: Raw request URI or status message.

        Returns:
            The decoded text and the charset to encode it with, the latter
            :obj:`None` for UTF-8.

        """
        value = self.decode(text)
        for charset in (None, detect(text)):
            try:
                if value.encode(charset or 'utf-8') == text:
                    return value, charset
            except (LookupError, UnicodeError):
                pass
        return text.decode('latin-1'), 'latin-1'
