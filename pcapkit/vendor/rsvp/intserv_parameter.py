# -*- coding: utf-8 -*-
"""Integrated Services Parameter Names
=========================================

.. module:: pcapkit.vendor.rsvp.intserv_parameter

This module contains the vendor crawler for **Integrated Services Parameter
Names**, which is automatically generating
:class:`pcapkit.const.rsvp.intserv_parameter.IntServParameter`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.intserv_service import IntServService

__all__ = ['IntServParameter']


class IntServParameter(IntServService):
    """Integrated Services Parameter Names"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/integ-serv/integ-serv-4.csv'


if __name__ == '__main__':
    IntServParameter()
