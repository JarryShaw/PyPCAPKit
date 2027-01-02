# -*- coding: utf-8 -*-
"""RSerPool Update Action Types
==================================

.. module:: pcapkit.vendor.rserpool.update_action

This module contains the vendor crawler for **RSerPool Update Action Types**,
which is automatically generating
:class:`pcapkit.const.rserpool.update_action.UpdateAction`.

The registry is IANA's ``Update Action Types`` table, which
:rfc:`5353#section-5.2` established for the Update Action field, two octets, of
an ``ENRP_HANDLE_UPDATE`` message (:rfc:`5353#section-2.4`).

"""
from __future__ import annotations

from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

__all__ = ['UpdateAction']


class UpdateAction(ASAPMessageType):
    """RSerPool Update Action Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-3.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 4


if __name__ == '__main__':
    UpdateAction()
