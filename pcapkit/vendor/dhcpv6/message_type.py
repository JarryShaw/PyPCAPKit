# -*- coding: utf-8 -*-
"""DHCPv6 Message Types
==========================

.. module:: pcapkit.vendor.dhcpv6.message_type

This module contains the vendor crawler for **DHCPv6 Message Types**,
which is automatically generating
:class:`pcapkit.const.dhcpv6.message_type.MessageType`.

IANA's DHCPv6 registries carry a ``Status`` column between the name and the
references, which :meth:`MessageType.process` folds into the name before
:meth:`~pcapkit.vendor.default.Vendor.process` reads the ``Value, Description,
Reference`` shape it expects. The other crawlers of :mod:`pcapkit.vendor.dhcpv6`
built from those registries inherit it.

"""

import csv
import io
import sys

from pcapkit.vendor.default import Vendor

__all__ = ['MessageType']


class MessageType(Vendor):
    """DHCPv6 Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters-1.csv'

    def process(self, data: 'list[str]') -> 'tuple[list[str], list[str]]':
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, of the rows reshaped to the
            value, the name with its status in parentheses where it has one, and
            the references. A registry listing no unassigned range resolves
            every value it does not list as ``Unassigned``.

        """
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator='\n')
        for item in csv.reader(data):
            name, status = item[1], item[-2].strip()
            writer.writerow([item[0], f'{name} ({status})' if status else name, item[-1]])

        enum, miss = super().process(buffer.getvalue().splitlines())
        if not miss:
            miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    sys.exit(MessageType())  # type: ignore[arg-type]
