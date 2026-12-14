# -*- coding: utf-8 -*-
"""data models for NNTP protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from typing import Optional

    from typing_extensions import Literal

    from pcapkit.const.nntp.command import Command as Enum_Command
    from pcapkit.const.nntp.response_code import ResponseCode
    from pcapkit.protocols.application.nntp.protocol import Type as NNTP_Type

__all__ = [
    'NNTP',
    'Response', 'Command', 'Block',
]


class NNTP(Protocol):
    """Data model for NNTP protocol."""

    #: Type.
    type: 'NNTP_Type'


@info_final
class Response(NNTP):
    """Data model for an NNTP response, single-line or multi-line
    (:rfc:`3977#section-3.1`)."""

    #: Type.
    type: 'Literal[NNTP_Type.RESPONSE]'
    #: Response code.
    code: 'ResponseCode'
    #: Text after the code and SP, arguments included; :obj:`None` where the
    #: line ends with the code, and :class:`bytes` where it is not UTF-8.
    text: 'Optional[str | bytes]'
    #: Arguments :attr:`code` has (:rfc:`3977#section-3.2`), as sent, empty for
    #: a code with none; :obj:`None` where :attr:`text` does not open with them.
    args: 'Optional[tuple[str, ...]]'
    #: Lines of the multi-line data block, as sent, dot-stuffed, without their
    #: CRLF or the terminating line; :obj:`None` for no block.
    lines: 'Optional[tuple[bytes, ...]]'
    #: The same lines with the dot-stuffing undone.
    body: 'Optional[tuple[bytes, ...]]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[NNTP_Type.RESPONSE]', code: 'ResponseCode', text: 'Optional[str | bytes]', args: 'Optional[tuple[str, ...]]', lines: 'Optional[tuple[bytes, ...]]', body: 'Optional[tuple[bytes, ...]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Command(NNTP):
    """Data model for an NNTP command (:rfc:`3977#section-3.1`), with the
    multi-line data block ``TAKETHIS`` streams after it
    (:rfc:`4644#section-2.5`)."""

    #: Type.
    type: 'Literal[NNTP_Type.COMMAND]'
    #: Command keyword.
    cmmd: 'Enum_Command'
    #: Arguments, in order, each :class:`bytes` where it is not UTF-8.
    args: 'tuple[str | bytes, ...]'
    #: Keyword as received, in its original case; :attr:`cmmd` is the
    #: case-insensitive lookup of it.
    raw_cmmd: 'bytes'
    #: The run of SP and TAB before each argument, as sent.
    seps: 'tuple[bytes, ...]'
    #: The run of SP and TAB before the CRLF, as sent.
    trail: 'bytes'
    #: Lines of the multi-line data block, as for :attr:`Response.lines`.
    lines: 'Optional[tuple[bytes, ...]]'
    #: The same lines with the dot-stuffing undone.
    body: 'Optional[tuple[bytes, ...]]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[NNTP_Type.COMMAND]', cmmd: 'Enum_Command', args: 'tuple[str | bytes, ...]', raw_cmmd: 'bytes', seps: 'tuple[bytes, ...]', trail: 'bytes', lines: 'Optional[tuple[bytes, ...]]', body: 'Optional[tuple[bytes, ...]]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Block(NNTP):
    """Data model for a multi-line data block whose initial line, if any, an
    earlier segment carried, up to and including its terminating line
    (:rfc:`3977#section-3.1.1`)."""

    #: Type.
    type: 'Literal[NNTP_Type.BLOCK]'
    #: Lines as sent, dot-stuffed, without their CRLF or the terminating line.
    lines: 'tuple[bytes, ...]'
    #: The same lines with the dot-stuffing undone.
    body: 'tuple[bytes, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[NNTP_Type.BLOCK]', lines: 'tuple[bytes, ...]', body: 'tuple[bytes, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
