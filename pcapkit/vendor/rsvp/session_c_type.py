# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 1 SESSION
=============================================

.. module:: pcapkit.vendor.rsvp.session_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 1
SESSION**, which is automatically generating
:class:`pcapkit.const.rsvp.session_c_type.SessionCType`.

IANA keeps a C-Type registry for each object class, ``rsvp-parameters-5`` on, titled
with the class it belongs to, which the docstring of each crawler built from one
repeats. Those crawlers inherit this one, and with it the fallback resolving a
C-Type its registry does not list as ``Unassigned``.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['SessionCType']


class SessionCType(Vendor):
    """RSVP Class Types or C-Types - 1 SESSION"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-6.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving each
            value the registry does not list as unassigned.

        """
        enum, miss = super().process(data)
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    SessionCType()
