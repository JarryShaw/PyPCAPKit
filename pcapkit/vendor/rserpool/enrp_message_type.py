# -*- coding: utf-8 -*-
"""ENRP Message Types
========================

.. module:: pcapkit.vendor.rserpool.enrp_message_type

This module contains the vendor crawler for **ENRP Message Types**,
which is automatically generating
:class:`pcapkit.const.rserpool.enrp_message_type.ENRPMessageType`.

The registry is IANA's ``Endpoint Handlespace Redundancy Protocol (ENRP) Message
Types`` table, which :rfc:`5353#section-5.1` established. IANA lists
``ENRP_ERROR`` at ``0x10``, but :rfc:`5353#section-2.10` and the table of its
section 5.1 give ``0x0a``, which the ``0x0b-0xff`` row after it leaves as the only
code to fit, so :meth:`ENRPMessageType.process` moves the row to ``0x0a``.

"""
from __future__ import annotations

from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

__all__ = ['ENRPMessageType']


class ENRPMessageType(ASAPMessageType):
    """ENRP Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-2.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data, with ``ENRP_ERROR`` at the ``0x0a`` its RFC gives.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        return super().process([line.replace('0x10,ENRP_ERROR', '0x0a,ENRP_ERROR') for line in data])


if __name__ == '__main__':
    ENRPMessageType()
