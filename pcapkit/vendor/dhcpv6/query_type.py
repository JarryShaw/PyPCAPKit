# -*- coding: utf-8 -*-
"""DHCPv6 Leasequery Query Types
===================================

.. module:: pcapkit.vendor.dhcpv6.query_type

This module contains the vendor crawler for **DHCPv6 Leasequery Query Types**,
which is automatically generating
:class:`pcapkit.const.dhcpv6.query_type.QueryType`.

"""

import sys

from pcapkit.vendor.dhcpv6.message_type import MessageType

__all__ = ['QueryType']


class QueryType(MessageType):
    """DHCPv6 Leasequery Query Types"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters-7.csv'


if __name__ == '__main__':
    sys.exit(QueryType())  # type: ignore[arg-type]
