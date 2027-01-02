# -*- coding: utf-8 -*-
"""ICMP Parameter Problem Codes
==================================

.. module:: pcapkit.vendor.icmp.parameter_problem_code

This module contains the vendor crawler for **ICMP Parameter Problem
Codes**, which is automatically generating
:class:`pcapkit.const.icmp.parameter_problem_code.ParameterProblemCode`.

.. versionchanged:: 1.13.0

   Subclasses :class:`~pcapkit.vendor.icmp.type.Type`, so the Unassigned fill
   is generated after IANA's ranges rather than ahead of them (:issue:`3778`).

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['ParameterProblemCode']


class ParameterProblemCode(Type):
    """ICMP Parameter Problem Codes [:rfc:`792`][:rfc:`1108`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-12.csv'


if __name__ == '__main__':
    ParameterProblemCode()
