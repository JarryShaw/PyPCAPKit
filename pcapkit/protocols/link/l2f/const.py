# -*- coding: utf-8 -*-
"""constants for L2F packets

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from pcapkit.const.l2f.close_suboption import CloseSuboption as Enum_CloseSuboption
from pcapkit.const.l2f.conf_suboption import ConfSuboption as Enum_ConfSuboption
from pcapkit.const.l2f.message_type import MessageType as Enum_MessageType
from pcapkit.const.l2f.open_suboption import OpenSuboption as Enum_OpenSuboption
from pcapkit.const.l2f.protocol import Protocol as Enum_Protocol

__all__ = ['L2F_VERSION', 'L2F_RESERVED', 'L2F_PROTOCOLS', 'L2F_ECHO_LIMIT', 'L2F_DIGEST_LENGTH',
           'L2F_ECHOES', 'L2F_SUBOPTION_TYPES', 'L2F_SUBOPTIONS']

#: The ``Ver`` an L2F header carries (:rfc:`2341#section-4.2.3`).
L2F_VERSION = 1

#: Bits 4 to 11 of the flags word, which must be zero (:rfc:`2341#section-4.2.3`), in
#: their on-wire positions.
L2F_RESERVED = 0x0FF0

#: The protocols :rfc:`2341#section-4.2.4` recognises.
L2F_PROTOCOLS = frozenset({Enum_Protocol.L2F_PROTO, Enum_Protocol.L2F_PPP, Enum_Protocol.L2F_SLIP})

#: Octets of payload an ``L2F_ECHO`` carries at most, after its type octet
#: (:rfc:`2341#section-4.4.6`); its ``L2F_ECHO_RESP`` sends them back.
L2F_ECHO_LIMIT = 64

#: The length of the ``L2F_OPEN_RESP`` of an ``L2F_OPEN`` on MID 0, an MD5 digest
#: (:rfc:`2341#section-4.4.3`).
L2F_DIGEST_LENGTH = 0x10

#: The message types whose payload after the type octet is data, not sub-options,
#: and which are sent on MID 0 (:rfc:`2341#section-4.4.6`, :rfc:`2341#section-4.4.7`).
L2F_ECHOES = frozenset({Enum_MessageType.L2F_ECHO, Enum_MessageType.L2F_ECHO_RESP})

#: The enumeration of each message type's sub-options (:rfc:`2341#section-4.4`).
L2F_SUBOPTION_TYPES = {
    Enum_MessageType.L2F_CONF: Enum_ConfSuboption,
    Enum_MessageType.L2F_OPEN: Enum_OpenSuboption,
    Enum_MessageType.L2F_CLOSE: Enum_CloseSuboption,
}

#: Each sub-option of a message type (:rfc:`2341#section-4.4.2` to
#: :rfc:`2341#section-4.4.5`), as the octets of the length before its value, ``0``
#: for none, and the octets of a value with none.
L2F_SUBOPTIONS = {
    Enum_MessageType.L2F_CONF: {
        Enum_ConfSuboption.L2F_CONF_NAME: (1, 0),
        Enum_ConfSuboption.L2F_CONF_CHAL: (1, 0),
        Enum_ConfSuboption.L2F_CONF_CLID: (0, 4),
    },
    Enum_MessageType.L2F_OPEN: {
        Enum_OpenSuboption.L2F_OPEN_NAME: (1, 0),
        Enum_OpenSuboption.L2F_OPEN_CHAL: (1, 0),
        Enum_OpenSuboption.L2F_OPEN_RESP: (1, 0),
        Enum_OpenSuboption.L2F_ACK_LCP1: (2, 0),
        Enum_OpenSuboption.L2F_ACK_LCP2: (2, 0),
        Enum_OpenSuboption.L2F_OPEN_TYPE: (0, 1),
        Enum_OpenSuboption.L2F_OPEN_ID: (0, 1),
        Enum_OpenSuboption.L2F_REQ_LCP0: (2, 0),
    },
    Enum_MessageType.L2F_CLOSE: {
        Enum_CloseSuboption.L2F_CLOSE_WHY: (0, 4),
        Enum_CloseSuboption.L2F_CLOSE_STR: (2, 0),
    },
}  # type: dict[Enum_MessageType, dict[int, tuple[int, int]]]
