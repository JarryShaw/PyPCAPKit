# -*- coding: utf-8 -*-
"""constants for ENRP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

__all__ = ['ENRP_TYPES', 'ENRP_FLAGS', 'ENRP_UPDATE', 'ENRP_TARGET', 'ENRP_LENGTHS', 'ENRP_UPDATE_ACTIONS',
           'ENRP_REJECT']

#: The Message Types :rfc:`5353#section-2` defines, ENRP_PRESENCE to ENRP_ERROR;
#: the value of another has no format to read.
ENRP_TYPES = range(0x01, 0x0B)

#: The Message Flags each Message Type defines, by type, being the W flag of an
#: ENRP_HANDLE_TABLE_REQUEST, the M and R flags of an ENRP_HANDLE_TABLE_RESPONSE
#: and the R flag of an ENRP_LIST_RESPONSE (:rfc:`5353#section-2.2`,
#: :rfc:`5353#section-2.3`, :rfc:`5353#section-2.6`); a type not keyed defines none.
ENRP_FLAGS = {
    0x02: 0x01,
    0x03: 0x03,
    0x06: 0x01,
}

#: The Message Type whose Update Action and reserved field follow the server IDs,
#: ENRP_HANDLE_UPDATE (:rfc:`5353#section-2.4`).
ENRP_UPDATE = 0x04

#: The Message Types whose Targeting Server's ID follows the server IDs,
#: ENRP_INIT_TAKEOVER, ENRP_INIT_TAKEOVER_ACK and ENRP_TAKEOVER_SERVER
#: (:rfc:`5353#section-2.7` to :rfc:`5353#section-2.9`).
ENRP_TARGET = (0x07, 0x08, 0x09)

#: The Message Length of the Message Types that carry no parameter,
#: ENRP_HANDLE_TABLE_REQUEST and ENRP_LIST_REQUEST (:rfc:`5353#section-2.2`,
#: :rfc:`5353#section-2.5`).
ENRP_LENGTHS = {
    0x02: 12,
    0x05: 12,
}

#: The Update Actions :rfc:`5353#section-2.4` defines, ADD_PE and DEL_PE; the
#: others are reserved and must not be used.
ENRP_UPDATE_ACTIONS = (0x0000, 0x0001)

#: The R flag of each Message Type that has one, by type, set where the message
#: rejects a request and then holds no parameter: no pool entry in an
#: ENRP_HANDLE_TABLE_RESPONSE and no Server Information parameter in an
#: ENRP_LIST_RESPONSE (:rfc:`5353#section-2.3`, :rfc:`5353#section-2.6`).
ENRP_REJECT = {
    0x03: 0x01,
    0x06: 0x01,
}
