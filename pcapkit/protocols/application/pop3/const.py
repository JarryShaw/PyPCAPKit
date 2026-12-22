# -*- coding: utf-8 -*-
"""constants for POP3 protocol

.. versionadded:: 1.10.0

"""
import re
from typing import TYPE_CHECKING

from pcapkit.const.pop3.command import Command

if TYPE_CHECKING:
    from typing_extensions import Literal

__all__ = [
    'POP3_COMMAND', 'POP3_COMMAND_MAX', 'POP3_UTF8_COMMANDS',
    'POP3_STATUS', 'POP3_STATUS_MAX', 'POP3_RESP_CODE',
    'POP3_CHALLENGE', 'POP3_BASE64',
]

#: A POP3 command line, CRLF excluded. A keyword of three or four printable
#: ASCII characters, then each parameter after a single SP
#: (:rfc:`2449#section-3`). A parameter is printable ASCII, or UTF-8 as well for
#: the keywords of :data:`POP3_UTF8_COMMANDS`, which the reader checks.
POP3_COMMAND = re.compile(rb'(?P<cmmd>[\x21-\x7e]{3,4})(?P<args>(?: [\x21-\x7e\x80-\xff]+)*)\Z')
#: The most octets a command line holds, CRLF included (:rfc:`2449#section-4`).
POP3_COMMAND_MAX = 255
#: The commands whose parameters may hold UTF-8 beyond ASCII
#: (:rfc:`6856#section-2.2`).
POP3_UTF8_COMMANDS = frozenset({Command.USER, Command.PASS, Command.APOP})

#: The first line of a POP3 response, CRLF excluded. A status indicator, then SP
#: and the text where any follows (:rfc:`1939#section-3`).
POP3_STATUS = re.compile(rb'(?P<status>\+OK|-ERR)(?: (?P<text>[^\r\n]*))?\Z')
#: The most octets the first line of a response holds, CRLF included
#: (:rfc:`2449#section-4`).
POP3_STATUS_MAX = 512
#: The response code a response's text opens with (:rfc:`2449#section-8`), its
#: levels separated by ``/``, as the ``resp-code`` grammar of
#: :rfc:`2449#section-3` has them.
POP3_RESP_CODE = re.compile(r'\[(?P<code>[\x21-\x2e\x30-\x5c\x5e-\x7f]+(?:/[\x21-\x2e\x30-\x5c\x5e-\x7f]+)*)\]')

#: A server challenge, CRLF excluded. ``+``, SP and the challenge
#: (:rfc:`5034#section-4`), which the reader checks against :data:`POP3_BASE64`.
POP3_CHALLENGE = re.compile(rb'\+ (?P<challenge>[^\r\n]*)\Z')
#: A challenge in Base64, which is empty for an empty challenge
#: (:rfc:`5034#section-4`), as the ``base64`` grammar of :rfc:`5034#section-5`
#: has it.
POP3_BASE64 = re.compile(rb'(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z')

#: What each engine does with a line breaking a rule, keyed by the protocol:
#: Wireshark's ``dissect_pop`` (:file:`dissectors/packet-pop.c`) checks none of
#: the rules, and neither DPKT nor Scapy dissects POP3 (:ref:`mimic-mode-pop3`).
_MIMIC_RULES = {
    'pop3': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]
