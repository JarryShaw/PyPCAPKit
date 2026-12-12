# -*- coding: utf-8 -*-
"""DHCPv6 DUIDs
==================

.. module:: pcapkit.vendor.dhcpv6.duid_type

This module contains the vendor crawler for **DHCPv6 DUIDs**,
which is automatically generating
:class:`pcapkit.const.dhcpv6.duid_type.DUIDType`.

The registry lists no unassigned range: a value of the two-octet DUID type it
does not list resolves as ``Unassigned``.

"""

import sys

from pcapkit.vendor.dhcpv6.message_type import MessageType

__all__ = ['DUIDType']


class DUIDType(MessageType):
    """DHCPv6 DUIDs"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters-6.csv'


if __name__ == '__main__':
    sys.exit(DUIDType())  # type: ignore[arg-type]
