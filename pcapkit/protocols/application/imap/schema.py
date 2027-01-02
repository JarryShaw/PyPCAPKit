# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for internet message access protocol

.. versionadded:: 1.11.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.fields.misc import ForwardMatchField, PayloadField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.imap.const import (IMAP_COMMAND, IMAP_CONTINUATION,
                                                      IMAP_CONTINUE_REQ, IMAP_DATA, IMAP_LITERAL,
                                                      IMAP_STATUS)
from pcapkit.protocols.schema import Schema, schema_final

__all__ = ['IMAP']

if TYPE_CHECKING:
    from typing import Any, Optional

    from pcapkit.protocols.protocol import ProtocolBase


def imap_kind(line: bytes) -> Optional[str]:
    """The kind of message ``line`` opens.

    ``line`` is read as the first of these that it is: a command continuation
    request (:rfc:`9051#section-7.6`), a status response, which only ``OK``,
    ``NO`` and ``BAD`` may be when tagged (:rfc:`9051#section-7.1`), server
    data (:rfc:`9051#section-7`), a command (:rfc:`9051#section-2.2.1`), or a
    client's continuation line (:rfc:`9051#section-6.2.2`,
    :rfc:`9051#section-6.3.13`).

    Args:
        line: The first line of the message, CRLF excluded.

    Returns:
        ``'continue_req'``, ``'status'``, ``'server_data'``, ``'command'`` or
        ``'continuation'``, the value of its
        :class:`~pcapkit.protocols.application.imap.protocol.Type`, or
        :obj:`None` if ``line`` opens no message.

    """
    if IMAP_CONTINUE_REQ.match(line) is not None:
        return 'continue_req'
    if (match := IMAP_STATUS.match(line)) is not None \
            and (match.group('tag') == b'*' or match.group('status').upper() in (b'OK', b'NO', b'BAD')):
        return 'status'
    if IMAP_DATA.match(line) is not None:
        return 'server_data'
    if IMAP_COMMAND.match(line) is not None:
        return 'command'
    if IMAP_CONTINUATION.match(line) is not None:
        return 'continuation'
    return None


def imap_split(data: bytes) -> Optional[tuple[tuple[bytes, ...], tuple[Optional[bytes], ...], int]]:
    """Split the message ``data`` opens with into its lines and the literals between them.

    A message is a line, and, where the line is of a command or server data
    and ends with a literal's announcement (see
    :data:`~pcapkit.protocols.application.imap.const.IMAP_LITERAL`), the
    literal's octets, by their count, and the line continuing the message
    after them, which may end with another (:rfc:`9051#section-2.2`,
    :rfc:`9051#section-4.3`). Every line ends with CRLF, and holds no CR or
    LF before it. A literal whose octets would start where ``data`` ends is
    pending, as a client sends a synchronizing literal's octets only after
    the server's continuation request.

    Args:
        data: Octets of the segment from the message on.

    Returns:
        The lines, CRLF excluded, the literals' octets, :obj:`None` for a
        pending one, and the octets of the message; or :obj:`None` if
        ``data`` opens with no whole message.

    """
    end = data.find(b'\r\n')
    if end < 0 or (kind := imap_kind(data[:end])) is None:
        return None
    lines = [data[:end]]
    literals = []  # type: list[Optional[bytes]]
    offset = end + 2
    while kind in ('command', 'server_data') and (match := IMAP_LITERAL.search(lines[-1])) is not None:
        try:
            size = int(match.group('size'))
        except ValueError:  # NOTE: more digits than int() converts, so larger than any segment
            return None
        if offset == len(data):
            literals.append(None)
            break
        end = data.find(b'\r\n', offset + size)
        if offset + size > len(data) or end < 0 or b'\r' in data[offset + size:end] \
                or b'\n' in data[offset + size:end]:
            return None
        literals.append(data[offset:offset + size])
        lines.append(data[offset + size:end])
        offset = end + 2
    return tuple(lines), tuple(literals), offset


def imap_layer_length(packet: dict[str, Any]) -> int:
    """Compute :attr:`IMAP.data`'s length.

    Args:
        packet: Packet data, with :attr:`IMAP.test` already matched.

    Returns:
        The octets of the message :attr:`IMAP.test` opens with (see
        :func:`imap_split`), else all of them; ``-1``, the length of the value
        packed, where :attr:`IMAP.test` was not given.

    """
    test = packet.get('test')
    if not isinstance(test, bytes):
        return -1
    split = imap_split(test)
    return len(test) if split is None else split[2]


@schema_final
class IMAP(Schema):
    """Header schema for IMAP packet."""

    #: The octets from here on, matched forward, which :attr:`data` takes its
    #: length from.
    test: bytes = ForwardMatchField(BytesField(length=lambda pkt: pkt['__length__']))
    #: Packet data, a command or a response, with its literals.
    data: bytes = BytesField(length=imap_layer_length)
    #: Payload, the octets after :attr:`data`.
    payload: bytes = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, data: bytes, payload: bytes | ProtocolBase | Schema) -> None: ...
