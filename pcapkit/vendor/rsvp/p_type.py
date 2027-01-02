# -*- coding: utf-8 -*-
"""RSVP Policy Elements (P-Types)
====================================

.. module:: pcapkit.vendor.rsvp.p_type

This module contains the vendor crawler for **RSVP Policy Elements
(P-Types)**, which is automatically generating
:class:`pcapkit.const.rsvp.p_type.PType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import re

from pcapkit.vendor.default import Vendor

__all__ = ['PType']


class PType(Vendor):
    """RSVP Policy Elements (P-Types)"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/cops-parameters/cops-parameters-19.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        The registry's P-Type column is hexadecimal (``0x01``), so each code
        is read in base 16 before :meth:`~pcapkit.vendor.default.Vendor.process`
        reads it.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving each
            value the registry does not list as unassigned.

        """
        enum, miss = super().process([re.sub(r'^0[xX]([0-9A-Fa-f]+)', lambda match: str(int(match.group(1), 16)),
                                             line) for line in data])
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    PType()
