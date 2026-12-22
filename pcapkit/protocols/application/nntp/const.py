# -*- coding: utf-8 -*-
"""constants for NNTP protocol

.. versionadded:: 1.12.0

"""
import re
from typing import TYPE_CHECKING

from pcapkit.const.nntp.command import Command
from pcapkit.const.nntp.response_code import ResponseCode

if TYPE_CHECKING:
    from typing_extensions import Literal

__all__ = [
    'NNTP_COMMAND', 'NNTP_ARGUMENT', 'NNTP_TOKEN', 'NNTP_COMMAND_MAX', 'NNTP_ARGUMENT_MAX',
    'NNTP_BASE_COMMANDS', 'NNTP_OCTET_COMMANDS', 'NNTP_DATASTREAM_COMMANDS',
    'NNTP_RESPONSE', 'NNTP_TEXT', 'NNTP_RESPONSE_MAX', 'NNTP_LONG_RESPONSES', 'NNTP_MULTILINE',
    'NNTP_ARGUMENTS',
]

#: An NNTP command line, CRLF excluded. A keyword, each argument after a run of
#: SP and TAB, and the run the ``EOL`` grammar allows before the CRLF
#: (:rfc:`3977#section-9.2`). An argument is any octets but NUL, CR, LF, SP and
#: TAB, as AUTHINFO's are (:rfc:`4643#section-3.1`); the reader checks the others
#: against :data:`NNTP_TOKEN`.
NNTP_COMMAND = re.compile(rb'(?P<cmmd>[A-Za-z][A-Za-z0-9.-]{2,})'
                          rb'(?P<args>(?:[ \t]+[^\x00\t\n\r ]+)*)(?P<trail>[ \t]*)\Z')
#: Each argument of :data:`NNTP_COMMAND`'s ``args`` and the run before it.
NNTP_ARGUMENT = re.compile(rb'([ \t]+)([^\x00\t\n\r ]+)')
#: A ``token`` argument (:rfc:`3977#section-9.8`), octets the reader then
#: decodes as UTF-8.
NNTP_TOKEN = re.compile(rb'[\x21-\x7e\x80-\xff]+\Z')
#: The most octets a command line holds, CRLF included (:rfc:`3977#section-3.1`).
NNTP_COMMAND_MAX = 512
#: The most octets an argument holds (:rfc:`3977#section-3.1`), each argument
#: alone, as :rfc:`4643#section-2.4` reads the limit.
NNTP_ARGUMENT_MAX = 497
#: The commands :rfc:`3977` defines, which alone are held to
#: :data:`NNTP_COMMAND_MAX` and :data:`NNTP_ARGUMENT_MAX`, since a server may
#: relax both for an extension's (:rfc:`3977#section-3.1`).
NNTP_BASE_COMMANDS = frozenset({
    Command.ARTICLE, Command.BODY, Command.CAPABILITIES, Command.DATE, Command.GROUP, Command.HDR,
    Command.HEAD, Command.HELP, Command.IHAVE, Command.LAST, Command.LIST, Command.LISTGROUP,
    Command.MODE, Command.NEWGROUPS, Command.NEWNEWS, Command.NEXT, Command.OVER, Command.POST,
    Command.QUIT, Command.STAT,
})
#: The commands whose arguments are any octets but NUL, CR and LF, not tokens
#: (``user-pass-char``, :rfc:`4643#section-3.1`).
NNTP_OCTET_COMMANDS = frozenset({Command.AUTHINFO})
#: The commands a multi-line data block follows at once (``command-datastream``,
#: :rfc:`4644#section-3.2`).
NNTP_DATASTREAM_COMMANDS = frozenset({Command.TAKETHIS})

#: The initial line of an NNTP response, CRLF excluded. A three-digit code,
#: then SP and the text where any follows (:rfc:`3977#section-9.4.1`).
NNTP_RESPONSE = re.compile(rb'(?P<code>[0-9]{3})(?: (?P<text>[^\r\n]*))?\Z')
#: A response's text with no NUL or DEL, as the ``U-CHAR`` grammar has it
#: (:rfc:`3977#section-9.8`); the reader decodes it as UTF-8 too.
NNTP_TEXT = re.compile(rb'[^\x00\x7f]*\Z')
#: The most octets an initial response line holds, CRLF included
#: (:rfc:`3977#section-3.1`).
NNTP_RESPONSE_MAX = 512
#: The responses whose initial line may hold more than
#: :data:`NNTP_RESPONSE_MAX` (:rfc:`4643#section-2.4`).
NNTP_LONG_RESPONSES = frozenset({ResponseCode.CODE_283, ResponseCode.CODE_383})
#: The multi-line responses (:rfc:`3977#appendix-C`); no extension adds one.
#: ``211`` is one after ``LISTGROUP`` alone (:rfc:`3977#section-3.2`).
NNTP_MULTILINE = frozenset({
    ResponseCode.CODE_100, ResponseCode.CODE_101, ResponseCode.CODE_211, ResponseCode.CODE_215,
    ResponseCode.CODE_220, ResponseCode.CODE_221, ResponseCode.CODE_222, ResponseCode.CODE_224,
    ResponseCode.CODE_225, ResponseCode.CODE_230, ResponseCode.CODE_231,
})

#: An ``article-number`` (:rfc:`3977#section-9.8`).
_NUMBER = rb'([0-9]{1,16})'
#: A ``message-id`` (:rfc:`3977#section-9.8`).
_MESSAGE_ID = rb'(<[\x21-\x3d\x3f-\x7e]{1,248}>)'
#: Base64 (:rfc:`3977#section-9.8`).
_BASE64 = rb'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
#: The trailing comment after the arguments (:rfc:`3977#section-9.4.1`).
_COMMENT = rb'(?: [^\r\n]*)?\Z'

#: Each response code with arguments mapped to their grammar, a group each,
#: before the trailing comment: :rfc:`3977#section-9.4.2`,
#: :rfc:`4643#section-3.3` and :rfc:`4644#section-3.3`. A ``newsgroup-name``
#: may be UTF-8, which the reader decodes it as.
NNTP_ARGUMENTS = {
    ResponseCode.CODE_111: re.compile(rb'([0-9]{14})' + _COMMENT),
    ResponseCode.CODE_211: re.compile(
        _NUMBER + b' ' + _NUMBER + b' ' + _NUMBER + rb' ([\x22-\x29\x2b\x2d-\x3e\x40-\x5a\x5e-\x7e\x80-\xff]+)'
        + _COMMENT),
    ResponseCode.CODE_220: re.compile(_NUMBER + b' ' + _MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_221: re.compile(_NUMBER + b' ' + _MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_222: re.compile(_NUMBER + b' ' + _MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_223: re.compile(_NUMBER + b' ' + _MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_238: re.compile(_MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_239: re.compile(_MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_283: re.compile(b'(' + _BASE64 + b')' + _COMMENT),
    ResponseCode.CODE_383: re.compile(b'(=|' + _BASE64 + b')' + _COMMENT),
    ResponseCode.CODE_401: re.compile(rb'([A-Za-z][A-Za-z0-9.-]{2,})' + _COMMENT),
    ResponseCode.CODE_431: re.compile(_MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_438: re.compile(_MESSAGE_ID + _COMMENT),
    ResponseCode.CODE_439: re.compile(_MESSAGE_ID + _COMMENT),
}

#: What each engine does with a line breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_nntp`` (:file:`dissectors/packet-nntp.c`) checks none of
#: the rules, and neither DPKT nor Scapy dissects NNTP (:ref:`mimic-mode-nntp`).
_MIMIC_RULES = {
    'nntp': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]
