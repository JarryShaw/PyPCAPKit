# -*- coding: utf-8 -*-
"""data models for IMAP protocol

.. versionadded:: 1.11.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Optional

    from typing_extensions import Literal

    from pcapkit.const.imap.command import Command as Enum_Command
    from pcapkit.const.imap.response_code import ResponseCode as Enum_ResponseCode
    from pcapkit.protocols.application.imap.protocol import LiteralType as IMAP_LiteralType
    from pcapkit.protocols.application.imap.protocol import Status as IMAP_Status
    from pcapkit.protocols.application.imap.protocol import Type as IMAP_Type

__all__ = [
    'IMAP',
    'StringLiteral',
    'Command', 'Status', 'ServerData', 'ContinueReq', 'Continuation',
]


class IMAP(Protocol):
    """Data model for IMAP protocol."""

    #: Type.
    type: 'IMAP_Type'


@info_final
class StringLiteral(Data):
    """Data model for a literal (:rfc:`9051#section-4.3`) and the line continuing
    the message after it."""

    #: Type, as its announcement, which ends the line before it, gives it.
    type: 'IMAP_LiteralType'
    #: Octet count its announcement gives.
    size: 'int'
    #: Its octets, undecoded; :obj:`None` where they would start where the
    #: segment ends.
    data: 'Optional[bytes]'
    #: The line after its octets, CRLF excluded, :class:`bytes` where it is not
    #: UTF-8; :obj:`None` where :attr:`data` is.
    text: 'Optional[str | bytes]'

    if TYPE_CHECKING:
        def __init__(self, type: 'IMAP_LiteralType', size: 'int', data: 'Optional[bytes]', text: 'Optional[str | bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Command(IMAP):
    """Data model for a command (:rfc:`9051#section-2.2.1`)."""

    #: Type.
    type: 'Literal[IMAP_Type.COMMAND]'
    #: Tag.
    tag: 'str'
    #: Command name.
    cmmd: 'Enum_Command'
    #: Command name as received, in its original case; :attr:`cmmd` is the
    #: case-insensitive lookup of it.
    raw_cmmd: 'bytes'
    #: Arguments after the command name and SP, undecoded, a literal's
    #: announcement included; :obj:`None` where the line ends with the name,
    #: and :class:`bytes` where they are not UTF-8.
    args: 'Optional[str | bytes]'
    #: Literals, each with the line after it, in order.
    literals: 'tuple[StringLiteral, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[IMAP_Type.COMMAND]', tag: 'str', cmmd: 'Enum_Command', raw_cmmd: 'bytes', args: 'Optional[str | bytes]', literals: 'tuple[StringLiteral, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Status(IMAP):
    """Data model for a status response (:rfc:`9051#section-7.1`)."""

    #: Type.
    type: 'Literal[IMAP_Type.STATUS]'
    #: Tag of the command it completes; :obj:`None` where it is untagged.
    tag: 'Optional[str]'
    #: Status.
    status: 'IMAP_Status'
    #: Status as received, in its original case.
    raw_status: 'bytes'
    #: Text after the status and SP, a response code it opens with included;
    #: :obj:`None` where the line ends with the status, and :class:`bytes`
    #: where it is not UTF-8.
    text: 'Optional[str | bytes]'
    #: Response code :attr:`text` opens with, if any.
    code: 'Optional[Enum_ResponseCode]'
    #: Arguments of :attr:`code`, if any.
    code_args: 'Optional[str]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[IMAP_Type.STATUS]', tag: 'Optional[str]', status: 'IMAP_Status', raw_status: 'bytes', text: 'Optional[str | bytes]', code: 'Optional[Enum_ResponseCode]', code_args: 'Optional[str]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ServerData(IMAP):
    """Data model for server data, an untagged response other than a status
    response (:rfc:`9051#section-7`)."""

    #: Type.
    type: 'Literal[IMAP_Type.SERVER_DATA]'
    #: Message number or count before the name, as of ``FETCH`` and
    #: ``EXISTS``; :obj:`None` where none leads.
    number: 'Optional[int]'
    #: Message number or count as received, its leading zeros included;
    #: :attr:`number` is its value.
    raw_number: 'Optional[bytes]'
    #: Response name, as received.
    name: 'str'
    #: Arguments after the name and SP, undecoded, a literal's announcement
    #: included; :obj:`None` where the line ends with the name, and
    #: :class:`bytes` where they are not UTF-8.
    args: 'Optional[str | bytes]'
    #: Literals, each with the line after it, in order.
    literals: 'tuple[StringLiteral, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[IMAP_Type.SERVER_DATA]', number: 'Optional[int]', raw_number: 'Optional[bytes]', name: 'str', args: 'Optional[str | bytes]', literals: 'tuple[StringLiteral, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ContinueReq(IMAP):
    """Data model for a command continuation request (:rfc:`9051#section-7.6`)."""

    #: Type.
    type: 'Literal[IMAP_Type.CONTINUE_REQ]'
    #: Text after ``+`` and SP, a response code it opens with included;
    #: :obj:`None` where the line is ``+`` alone, and :class:`bytes` where it is
    #: not UTF-8.
    text: 'Optional[str | bytes]'
    #: Response code :attr:`text` opens with, if any.
    code: 'Optional[Enum_ResponseCode]'
    #: Arguments of :attr:`code`, if any.
    code_args: 'Optional[str]'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[IMAP_Type.CONTINUE_REQ]', text: 'Optional[str | bytes]', code: 'Optional[Enum_ResponseCode]', code_args: 'Optional[str]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class Continuation(IMAP):
    """Data model for a client's continuation line: a response to an
    ``AUTHENTICATE`` challenge in Base64 or ``*`` cancelling it
    (:rfc:`9051#section-6.2.2`), or ``DONE`` ending ``IDLE``
    (:rfc:`9051#section-6.3.13`)."""

    #: Type.
    type: 'Literal[IMAP_Type.CONTINUATION]'
    #: The line, CRLF excluded.
    line: 'str'

    if TYPE_CHECKING:
        def __init__(self, type: 'Literal[IMAP_Type.CONTINUATION]', line: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
