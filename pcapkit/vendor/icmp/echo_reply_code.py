# -*- coding: utf-8 -*-
"""ICMP Echo Reply Codes
===========================

.. module:: pcapkit.vendor.icmp.echo_reply_code

This module contains the vendor crawler for **ICMP Echo Reply Codes**, which is
automatically generating
:class:`pcapkit.const.icmp.echo_reply_code.EchoReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['EchoReplyCode']


class EchoReplyCode(Type):
    """ICMP Echo Reply Codes [:rfc:`792`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-0.csv'


if __name__ == '__main__':
    EchoReplyCode()
