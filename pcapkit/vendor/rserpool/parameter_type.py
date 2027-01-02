# -*- coding: utf-8 -*-
"""RSerPool Parameter Types
==============================

.. module:: pcapkit.vendor.rserpool.parameter_type

This module contains the vendor crawler for **RSerPool Parameter Types**,
which is automatically generating
:class:`pcapkit.const.rserpool.parameter_type.ParameterType`.

The registry is IANA's ``RSerPool Parameter Types`` table, which
:rfc:`5354#section-5.1` established. Its last rows read ``0x11-0xfffffffe`` and
``0xffffffff``, as the RFC's tables do, but the Parameter Type is a 16-bit field
whose value 65535 is reserved for IETF-defined extensions (:rfc:`5354#section-2`),
so :meth:`ParameterType.process` reads them as ``0x11-0xfffe`` and ``0xffff``.

"""
from __future__ import annotations

from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

__all__ = ['ParameterType']


class ParameterType(ASAPMessageType):
    """RSerPool Parameter Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-4.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 4

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data, with the last rows cut to the 16-bit field.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        return super().process([line.replace('0xfffffffe', '0xfffe').replace('0xffffffff', '0xffff')
                                for line in data])


if __name__ == '__main__':
    ParameterType()
