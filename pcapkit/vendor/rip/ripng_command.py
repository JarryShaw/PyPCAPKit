# -*- coding: utf-8 -*-
"""RIPng Commands
====================

.. module:: pcapkit.vendor.rip.ripng_command

This module contains the vendor crawler for **RIPng Commands**,
which is automatically generating :class:`pcapkit.const.rip.ripng_command.RIPngCommand`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['RIPngCommand']


class RIPngCommand(Vendor):
    """RIPng Commands"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rip-types/rip-types-5.csv'


if __name__ == '__main__':
    RIPngCommand()
