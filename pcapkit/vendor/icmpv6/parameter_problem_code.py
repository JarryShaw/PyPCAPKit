# -*- coding: utf-8 -*-
"""ICMPv6 Parameter Problem Codes
====================================

.. module:: pcapkit.vendor.icmpv6.parameter_problem_code

This module contains the vendor crawler for **ICMPv6 Parameter Problem
Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.parameter_problem_code.ParameterProblemCode`.

.. versionchanged:: 1.13.0

   Subclasses :class:`~pcapkit.vendor.icmpv6.type.Type`, so the Unassigned fill
   is generated after IANA's ranges rather than ahead of them (:issue:`3778`).

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['ParameterProblemCode']


class ParameterProblemCode(Type):
    """ICMPv6 Parameter Problem Codes [:rfc:`4443`][:rfc:`7112`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-5.csv'


if __name__ == '__main__':
    ParameterProblemCode()
