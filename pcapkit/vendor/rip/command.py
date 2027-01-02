# -*- coding: utf-8 -*-
"""RIP Commands
==================

.. module:: pcapkit.vendor.rip.command

This module contains the vendor crawler for **RIP Commands**,
which is automatically generating :class:`pcapkit.const.rip.command.Command`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Command']


class Command(Vendor):
    """RIP Commands"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rip-types/rip-types-1.csv'


if __name__ == '__main__':
    Command()
