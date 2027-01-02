# -*- coding: utf-8 -*-
"""UDP Experimental Option Experiment Identifiers
====================================================

.. module:: pcapkit.vendor.udp.exid

This module contains the vendor crawler for **UDP Experimental Option Experiment Identifiers**,
which is automatically generating :class:`pcapkit.const.udp.exid.ExID`.

The registry is the ExID table TCP and UDP share, which
:rfc:`9868#section-26` points the UDP registry group at and
:class:`pcapkit.vendor.tcp.exid.ExID` reads, of which the rows naming UDP are
kept. A UDP ExID is always of 16 bits. IANA ends each UDP row's description
with ``, per [RFC 9868]``, which is moved to its references.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
import re

from pcapkit.vendor.tcp.exid import ExID as TCP_ExID

__all__ = ['ExID']


class ExID(TCP_ExID):
    """UDP Experimental Option Experiment Identifiers [:rfc:`9868`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFFFF'

    @staticmethod
    def rows(data: list[str]) -> list[tuple[str, str, str]]:
        """The registry's rows for UDP.

        Args:
            data: Registry data.

        Returns:
            Each row's value, description without its footnote marker or its
            trailing RFC, and references, that RFC included.

        """
        reader = csv.reader(data)
        next(reader)  # header
        rows = []  # type: list[tuple[str, str, str]]
        for item in reader:
            if 'UDP' not in re.split(r'\W+', item[1]):
                continue
            name, refs = re.sub(r'\s*\[\d+\]\Z', '', item[2]), item[3]
            match = re.fullmatch(r'(?P<name>.*?),\s*per\s*\[(?P<rfc>RFC\s*\d+)\]', name)
            if match is not None:
                name, refs = match.group('name'), f'{refs}[{match.group("rfc")}]'
            rows.append((item[0], name, refs))
        return rows


if __name__ == '__main__':
    ExID()
