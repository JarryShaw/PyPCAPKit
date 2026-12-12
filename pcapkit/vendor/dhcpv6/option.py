# -*- coding: utf-8 -*-
"""DHCPv6 Option Codes
=========================

.. module:: pcapkit.vendor.dhcpv6.option

This module contains the vendor crawler for **DHCPv6 Option Codes**,
which is automatically generating :class:`pcapkit.const.dhcpv6.option.Option`.

The registry's ``Client ORO`` and ``Singleton Option`` columns are left out:
neither changes an option's format.

"""

import sys

from pcapkit.vendor.dhcpv6.message_type import MessageType

__all__ = ['Option']


class Option(MessageType):
    """DHCPv6 Option Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters-2.csv'


if __name__ == '__main__':
    sys.exit(Option())  # type: ignore[arg-type]
