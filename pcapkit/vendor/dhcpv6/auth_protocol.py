# -*- coding: utf-8 -*-
"""DHCP Authentication Protocol Name Space Values
====================================================

.. module:: pcapkit.vendor.dhcpv6.auth_protocol

This module contains the vendor crawler for **DHCP Authentication Protocol Name
Space Values**, which is automatically generating
:class:`pcapkit.const.dhcpv6.auth_protocol.AuthProtocol`.

The registry is IANA's ``Protocol Name Space Values`` table of the
Authentication option, in the ``Value, Description, Reference`` shape
:meth:`~pcapkit.vendor.default.Vendor.process` reads. It lists no unassigned
range: a value of the one-octet field it does not list resolves as
``Unassigned``.

"""

import sys

from pcapkit.vendor.default import Vendor

__all__ = ['AuthProtocol']


class AuthProtocol(Vendor):
    """DHCP Authentication Protocol Name Space Values"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/auth-namespaces/auth-namespaces-1.csv'

    def process(self, data: 'list[str]') -> 'tuple[list[str], list[str]]':
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value the registry does not list.

        """
        enum, miss = super().process(data)
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    sys.exit(AuthProtocol())  # type: ignore[arg-type]
