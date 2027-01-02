# -*- coding: utf-8 -*-
"""RADIUS Packet Type Codes
==============================

.. module:: pcapkit.vendor.radius.code

This module contains the vendor crawler for **RADIUS Packet Type Codes**,
which is automatically generating :class:`pcapkit.const.radius.code.Code`.

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Code']


class Code(Vendor):
    """RADIUS Packet Type Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-27.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving the
            code ``0``, which the registry does not list, as unassigned.

        """
        enum, miss = super().process(data)
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    Code()
