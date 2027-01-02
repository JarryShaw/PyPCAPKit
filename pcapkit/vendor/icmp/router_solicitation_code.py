# -*- coding: utf-8 -*-
"""ICMP Router Solicitation Codes
====================================

.. module:: pcapkit.vendor.icmp.router_solicitation_code

This module contains the vendor crawler for **ICMP Router Solicitation Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.router_solicitation_code.RouterSolicitationCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['RouterSolicitationCode']


class RouterSolicitationCode(Type):
    """ICMP Router Solicitation Codes [:rfc:`1256`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-10.csv'


if __name__ == '__main__':
    RouterSolicitationCode()
