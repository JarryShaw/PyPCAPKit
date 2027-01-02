# -*- coding: utf-8 -*-
"""Operator Namespace Identifier for Attribute 126
=====================================================

.. module:: pcapkit.vendor.radius.operator_namespace

This module contains the vendor crawler for **Operator Namespace Identifier for
Attribute 126**, which is automatically generating
:class:`pcapkit.const.radius.operator_namespace.OperatorNamespace`.

The registry gives each Namespace ID in hexadecimal, beside a Contact column that
:meth:`OperatorNamespace.process` drops before
:meth:`~pcapkit.vendor.default.Vendor.process` reads the ``Value, Description,
Reference`` shape it expects.

"""
from __future__ import annotations

import csv
import io

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['OperatorNamespace']


class OperatorNamespace(ServiceType):
    """Operator Namespace Identifier for Attribute 126"""

    #: Value limit checker, of the Namespace ID octet (:rfc:`5580#section-4.1`).
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-19.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data, of ``Identifier``, ``Token``, ``Contact`` and
                ``Reference``.

        Returns:
            Enumeration fields and missing fields, of the rows reshaped to the
            Namespace ID, in decimal where it is one, the token and the
            references.

        """
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator='\n')
        for value, token, _, refs in csv.reader(data):
            if value.startswith('0x') and '-' not in value:
                value = str(int(value, 16))
            writer.writerow([value, token, refs])
        return super().process(buffer.getvalue().splitlines())


if __name__ == '__main__':
    OperatorNamespace()
