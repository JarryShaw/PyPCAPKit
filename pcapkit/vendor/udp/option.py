# -*- coding: utf-8 -*-
"""UDP Option Kind Numbers
=============================

.. module:: pcapkit.vendor.udp.option

This module contains the vendor crawler for **UDP Option Kind Numbers**,
which is automatically generating :class:`pcapkit.const.udp.option.Option`.

The registry :rfc:`9868#section-26` creates is laid out as TCP's, a Kind, its
Length and its Meaning, so the TCP crawler reads it.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.tcp.option import Option as TCP_Option

__all__ = ['Option']


class Option(TCP_Option):
    """UDP Option Kind Numbers"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/udp/udp-options.csv'


if __name__ == '__main__':
    Option()
