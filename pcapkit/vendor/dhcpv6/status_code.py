# -*- coding: utf-8 -*-
"""DHCPv6 Status Codes
=========================

.. module:: pcapkit.vendor.dhcpv6.status_code

This module contains the vendor crawler for **DHCPv6 Status Codes**,
which is automatically generating
:class:`pcapkit.const.dhcpv6.status_code.StatusCode`.

"""

import sys

from pcapkit.vendor.dhcpv6.message_type import MessageType

__all__ = ['StatusCode']


class StatusCode(MessageType):
    """DHCPv6 Status Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters-5.csv'


if __name__ == '__main__':
    sys.exit(StatusCode())  # type: ignore[arg-type]
