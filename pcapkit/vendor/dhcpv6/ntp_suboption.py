# -*- coding: utf-8 -*-
"""DHCPv6 NTP Time Source Suboptions
=======================================

.. module:: pcapkit.vendor.dhcpv6.ntp_suboption

This module contains the vendor crawler for **DHCPv6 NTP Time Source Suboptions**,
which is automatically generating
:class:`pcapkit.const.dhcpv6.ntp_suboption.NTPSuboption`.

The registry lists no unassigned range: a value of the two-octet suboption code
it does not list resolves as ``Unassigned``.

"""

import sys

from pcapkit.vendor.dhcpv6.message_type import MessageType

__all__ = ['NTPSuboption']


class NTPSuboption(MessageType):
    """DHCPv6 NTP Time Source Suboptions"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/ntp-time-source.csv'


if __name__ == '__main__':
    sys.exit(NTPSuboption())  # type: ignore[arg-type]
