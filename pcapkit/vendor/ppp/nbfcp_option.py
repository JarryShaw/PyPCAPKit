# -*- coding: utf-8 -*-
"""NetBIOS Frames Control Protocol (NBFCP) Configuration Options
===================================================================

.. module:: pcapkit.vendor.ppp.nbfcp_option

This module contains the vendor crawler for **NetBIOS Frames Control Protocol (NBFCP) Configuration Options**,
which is automatically generating :class:`pcapkit.const.ppp.nbfcp_option.NBFCPOption`.

A value is the Type of a Configuration Option of the NBF Control Protocol
(:rfc:`2097#section-3`). The registry lists type 0 as reserved, citing
:rfc:`2153`, which defines it as the Vendor-Specific option of every control
protocol (:rfc:`2153#section-2.1`), so :meth:`NBFCPOption.request` names it so.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['NBFCPOption']


class NBFCPOption(OSINLCPOption):
    """NetBIOS Frames Control Protocol (NBFCP) Configuration Options"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-22.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file.

        Args:
            text: Context from :attr:`~pcapkit.vendor.default.Vendor.LINK`.

        Returns:
            CSV data, the row of type 0 naming it the Vendor-Specific option
            (:rfc:`2153#section-2.1`, :issue:`3760`).

        """
        return ['0,Vendor-Specific,"[RFC2153, Section 2.1]"' if row.startswith('0,') else row
                for row in super().request(text)]


if __name__ == '__main__':
    NBFCPOption()
