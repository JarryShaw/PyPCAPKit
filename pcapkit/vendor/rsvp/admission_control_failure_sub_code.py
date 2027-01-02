# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 1 Admission Control Failure
==================================================

.. module:: pcapkit.vendor.rsvp.admission_control_failure_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 1 Admission Control
Failure**, which is automatically generating
:class:`pcapkit.const.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode`.

IANA keeps the Error Value sub-codes of an Error Code as a registry of its own, titled
with the code, which the docstring of each crawler built from one repeats. Those
crawlers inherit this one, and with it the fallback resolving an Error Value its
registry does not list as ``Unassigned``. The registries of Error Codes 12 and 36 list
none, and have no crawler.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['AdmissionControlFailureSubCode']


class AdmissionControlFailureSubCode(Vendor):
    """RSVP Sub-Codes - 1 Admission Control Failure"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-100.csv'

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
    AdmissionControlFailureSubCode()
