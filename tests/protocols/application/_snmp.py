# -*- coding: utf-8 -*-
"""Shared builders and set-up for the SNMP member modules beside this one. C.f. #3716.

Each mixes :class:`SNMPMixin` into its member's tests and :class:`MissingPycrateMixin`
into those without ``pycrate``. The SNMPv1 module keeps its own ``ber``, whose long form
takes one length octet only.

Nothing here imports :mod:`pcapkit` at module level: each call resolves its classes
from the import its test runs on.

"""
from __future__ import annotations

import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from unittest import TestCase as _Base
else:
    _Base = object

__all__ = ['MissingPycrateMixin', 'SNMPMixin', 'ber', 'number', 'udp']


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the shortest form (ITU-T X.690, section 8.1.3)."""
    body = b''.join(contents)
    if len(body) < 0x80:
        return bytes((tag, len(body))) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes((tag, 0x80 | len(size))) + size + body


def number(value: 'int') -> 'bytes':
    """The minimal two's-complement contents of ``value`` (ITU-T X.690, section 8.3)."""
    return value.to_bytes((value + (value < 0)).bit_length() // 8 + 1, 'big', signed=True)


def udp(port: 'int', payload: 'bytes') -> 'object':
    """A UDP datagram from port 1024 to ``port``, parsed."""
    from pcapkit.protocols.transport.udp.protocol import UDP

    return UDP(UDP(srcport=1024, dstport=port, payload=payload).data)


class SNMPMixin(_Base):
    """``MIMIC`` unset for each test, and a parse through the base, mixed in ahead of
    :class:`unittest.TestCase`."""

    def setUp(self) -> None:
        from pcapkit.utilities import config

        patcher = mock.patch.object(config, 'MIMIC', None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def parse(self, octets: 'bytes', mimic: 'object' = None) -> 'tuple[object, list[str]]':
        """``octets`` through the base, under ``mimic``, with the warnings it gave."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = SNMP(octets)
        return layer, [str(warning.message) for warning in caught]


class MissingPycrateMixin(_Base):
    """``pycrate`` faked absent for each test, mixed in ahead of :class:`unittest.TestCase`."""

    def setUp(self) -> None:
        from pcapkit.protocols.application.snmp import protocol as snmp_module

        for patcher in (mock.patch.object(snmp_module, '_PYCRATE', None),
                        mock.patch('pcapkit.utilities.warnings._MISSING_EXTRAS', {'asn1'})):
            patcher.start()
            self.addCleanup(patcher.stop)
