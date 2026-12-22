# -*- coding: utf-8 -*-
"""constants for IMAP protocol

.. versionadded:: 1.11.0

"""
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing_extensions import Literal

__all__ = [
    'IMAP_TAG', 'IMAP_CONTINUE_REQ', 'IMAP_STATUS', 'IMAP_DATA', 'IMAP_NZ_NUMBER_NAMES', 'IMAP_COMMAND',
    'IMAP_CONTINUATION', 'IMAP_LITERAL', 'IMAP_RESP_CODE', 'IMAP_NUMBER_MAX', 'IMAP_NUMBER64_MAX',
]

#: A tag, any ``ASTRING-CHAR`` but ``+`` as the ``tag`` grammar of
#: :rfc:`9051#section-9` has it, and so never ``*``.
IMAP_TAG = re.compile(rb'[\x21\x23\x24\x26\x27\x2c-\x5b\x5d-\x7a\x7c-\x7e]+\Z')

#: A command continuation request, CRLF excluded, ``+``, then SP and its text
#: where any follows (:rfc:`9051#section-7.6`). The ``continue-req`` grammar
#: of :rfc:`9051#section-9` requires the SP, which the reader checks.
IMAP_CONTINUE_REQ = re.compile(rb'\+(?: (?P<text>[^\r\n]*))?\Z')

#: A status response, CRLF excluded, ``*`` or a tag, the status, then SP and
#: its text where any follows (:rfc:`9051#section-7.1`). Only ``OK``, ``NO``
#: and ``BAD`` may be tagged, which the reader checks, and the ``resp-cond-*``
#: grammars of :rfc:`9051#section-9` require the SP, which it checks too.
IMAP_STATUS = re.compile(rb'(?P<tag>\*|[\x21\x23\x24\x26\x27\x2c-\x5b\x5d-\x7a\x7c-\x7e]+) '
                         rb'(?P<status>(?i:OK|NO|BAD|PREAUTH|BYE))(?: (?P<text>[^\r\n]*))?\Z')

#: Server data, CRLF excluded, ``*`` and SP, the message number or count and
#: SP where one leads, the response name, then SP and its arguments
#: (:rfc:`9051#section-7`). Each name of the ``response-data`` grammar of
#: :rfc:`9051#section-9`, and of :rfc:`3501#section-9`, opens with a letter.
#: A number with leading zeros leads only a name those grammars give a
#: number, ``EXISTS`` and ``RECENT`` a ``number``, which may have them, and
#: ``EXPUNGE`` and ``FETCH`` an ``nz-number``, which the reader checks.
IMAP_DATA = re.compile(rb'\* (?:(?P<number>0|[1-9][0-9]*|0[0-9]+(?= (?i:EXISTS|RECENT|EXPUNGE|FETCH)(?: |\Z))) )?'
                       rb'(?P<name>[A-Za-z][\x21\x23\x24\x26\x27\x2b-\x5b\x5e-\x7a\x7c-\x7e]*)'
                       rb'(?: (?P<args>[^\r\n]*))?\Z')

#: The response names an ``nz-number`` leads, which is neither zero nor
#: written with leading zeros, as the ``message-data`` grammar of
#: :rfc:`9051#section-9` and of :rfc:`3501#section-9` has them.
IMAP_NZ_NUMBER_NAMES = frozenset({b'EXPUNGE', b'FETCH'})

#: A command line, CRLF excluded, the tag, SP, the command name, an ``atom``,
#: then SP and its arguments (:rfc:`9051#section-2.2.1`), as the ``command``
#: and ``tag`` grammars of :rfc:`9051#section-9` have them.
IMAP_COMMAND = re.compile(rb'(?P<tag>[\x21\x23\x24\x26\x27\x2c-\x5b\x5d-\x7a\x7c-\x7e]+) '
                          rb'(?P<cmmd>[\x21\x23\x24\x26\x27\x2b-\x5b\x5e-\x7a\x7c-\x7e]+)(?: (?P<args>[^\r\n]*))?\Z')

#: A client's continuation line, CRLF excluded, a response in Base64, empty
#: for an empty one, or ``*`` cancelling, to the ``AUTHENTICATE`` command
#: (:rfc:`9051#section-6.2.2`), or the ``DONE`` ending ``IDLE``
#: (:rfc:`9051#section-6.3.13`), which is Base64 too.
IMAP_CONTINUATION = re.compile(rb'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z|\*\Z')

#: The announcement of a literal that ends a line, ``~`` for a ``literal8``
#: (:rfc:`9051#section-4.3.1`), the octet count in braces, and ``+`` before
#: the closing brace for a non-synchronizing literal (:rfc:`7888#section-3`),
#: which a ``literal8`` may be as well (:rfc:`7888#section-6`).
IMAP_LITERAL = re.compile(rb'(?P<binary>~)?\{(?P<size>[0-9]+)(?P<nonsync>\+)?\}\Z')

#: The response code a status response's text opens with, an ``atom`` and SP
#: and its arguments where any follow, in brackets, then SP, as the
#: ``resp-text`` grammar of :rfc:`9051#section-9` has them.
IMAP_RESP_CODE = re.compile(rb'\[(?P<code>[\x21\x23\x24\x26\x27\x2b-\x5b\x5e-\x7a\x7c-\x7e]+)'
                            rb'(?: (?P<args>[\x01-\x09\x0b\x0c\x0e-\x5c\x5e-\x7f]+))?\] ')

#: The largest ``number``, an unsigned 32-bit integer (:rfc:`9051#section-9`).
IMAP_NUMBER_MAX = 2 ** 32 - 1
#: The largest ``number64``, which counts a literal's octets, an unsigned
#: 63-bit integer (:rfc:`9051#section-9`).
IMAP_NUMBER64_MAX = 2 ** 63 - 1

#: What each engine does with a message breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_imap`` (:file:`dissectors/packet-imap.c`) checks none of
#: the rules, and neither DPKT nor Scapy dissects IMAP (:ref:`mimic-mode-imap`).
_MIMIC_RULES = {
    'imap': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]
