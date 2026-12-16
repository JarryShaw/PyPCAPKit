# -*- coding: utf-8 -*-
"""PPP OSINLCP Configuration Option Types
============================================

.. module:: pcapkit.vendor.ppp.osinlcp_option

This module contains the vendor crawler for **PPP OSINLCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.osinlcp_option.OSINLCPOption`.

A value is the Type of a Configuration Option of the OSI Network Layer Control
Protocol (:rfc:`1377#section-3`). The registry lists no unassigned range, and
neither do those of the other network control protocols, whose crawlers inherit
:meth:`OSINLCPOption.process`.

"""

from pcapkit.vendor.default import Vendor

__all__ = ['OSINLCPOption']


class OSINLCPOption(Vendor):
    """PPP OSINLCP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-14.csv'

    def process(self, data: 'list[str]') -> 'tuple[list[str], list[str]]':
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value the registry does not list as ``Unassigned`` where it lists no
            unassigned range.

        """
        enum, miss = super().process(data)
        if not miss:
            miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    OSINLCPOption()
