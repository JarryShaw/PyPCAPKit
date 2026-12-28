# -*- coding: utf-8 -*-
"""ForCES's and SSH's Wireshark-only flags, under every engine and unset (#4198).

Wireshark flags a ForCES TLV at a message's top level, and an OPER-TLV, of a type it
does not name, and an SSH packet length of 32768 or more. RFC 5810 and RFC 4253 allow
each, so under ``wireshark`` it warns on a parse, a rebuild and a construction and is
built; under any other value it reads and builds silently. Each site's ``Rule``
decides that: a mutant rule giving the flag to another engine, or accepting the value,
moves it.

"""
from __future__ import annotations

import importlib
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first, then ``pyshark``, which it does not
#: take, set as a value no table names.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy', 'pyshark')


def forces(kind: int, tlvs: bytes) -> bytes:
    """A ForCES message of ``kind`` from CE 0x40000001 to FE 2 of ``tlvs``."""
    return (bytes([0x10, kind]) + ((24 + len(tlvs)) // 4).to_bytes(2, 'big') + bytes.fromhex('40000001' '00000002')
            + bytes(8) + bytes.fromhex('60000000') + tlvs)


def tlv(code: int) -> bytes:
    """A top-level TLV of type ``code`` holding four zeros."""
    return code.to_bytes(2, 'big') + bytes.fromhex('0008' '00000000')


def lfb(code: int) -> bytes:
    """An LFBselect-TLV of LFB Class 1, instance 1, holding an empty OPER-TLV of type ``code``."""
    return bytes.fromhex('10000010' '00000001' '00000001') + code.to_bytes(2, 'big') + bytes.fromhex('0004')


def ssh(length: int) -> bytes:
    """An SSH binary packet of message number 2 whose packet length is ``length``."""
    return struct.pack('!IBB', length, 4, 2) + bytes(length - 6) + bytes(4)


def unknown(code: int) -> str:
    """What ForCES warns of a top-level TLV of type ``code`` under ``wireshark``."""
    return f'ForCES: unknown TLV type: {code:#06x} at the top level'


def unsupported(code: int) -> str:
    """What ForCES warns of an OPER-TLV of type ``code`` under ``wireshark``."""
    return f'ForCES: unsupported OPER-TLV type: {code:#06x}'


def large(length: int) -> str:
    """What SSH warns of a packet length of ``length`` under ``wireshark``."""
    return f'SSH: overly large packet length: {length}'


#: ForCES messages, by what each warns under ``wireshark``: Wireshark names the
#: REDIRECT-, ASResult-, ASTreason- and LFBselect-TLV, and the OPER-TLVs from
#: Reserved to TRCOMP.
FORCES = (
    *((f'tlv {code:#06x}', forces(0x0F, tlv(code)), []) for code in (0x0001, 0x0010, 0x0011)),
    *((f'tlv {code:#06x}', forces(0x0F, tlv(code)), [unknown(code)])
      for code in (0x0000, 0x0002, 0x000F, 0x0012, 0x0110, 0x0FFF, 0x1001, 0xFFFF)),
    *((f'oper {code:#06x}', forces(0x03, lfb(code)), []) for code in range(0x0000, 0x000F)),
    *((f'oper {code:#06x}', forces(0x03, lfb(code)), [unsupported(code)]) for code in (0x000F, 0x0010, 0xFFFF)),
    ('both', forces(0x03, tlv(0x0110) + lfb(0x000F) + lfb(0x0001) + tlv(0x0011)),
     [unknown(0x0110), unsupported(0x000F)]),
)

#: SSH binary packets, by what each warns under ``wireshark``.
SSH = tuple((f'length {length}', ssh(length), [large(length)] if length >= 32768 else [])
            for length in (12, 32764, 32772, 65532))

#: Each site's rule: the package and class reading it, its site, then a layer it
#: flags under ``wireshark`` and one it reads silently, each with what it would warn
#: and the value its rule is given.
RULES = (
    ('forces', 'ForCES', 'tlv_type', (forces(0x0F, tlv(0x0110)), unknown(0x0110), 0x0110),
     (forces(0x0F, tlv(0x0010)), unknown(0x0010), 0x0010)),
    ('forces', 'ForCES', 'oper_tlv_type', (forces(0x03, lfb(0x000F)), unsupported(0x000F), 0x000F),
     (forces(0x03, lfb(0x000E)), unsupported(0x000E), 0x000E)),
    ('ssh', 'SSH', 'packet_length', (ssh(32772), large(32772), 32772), (ssh(32764), large(32764), 32764)),
)


def load(package: str) -> Any:
    """The ``protocol`` module of :mod:`pcapkit.protocols.application` ``package``."""
    return importlib.import_module(f'pcapkit.protocols.application.{package}.protocol')


class VerdictTests(unittest.TestCase):
    """Each site's warning, on each path, under each engine and unset."""

    def assertFlags(self, cls: Any, cases: tuple[tuple[str, bytes, list[str]], ...]) -> None:  # pylint: disable=invalid-name
        """Pin what each of ``cases`` warns on a parse, a rebuild and a construction."""
        for label, raw, flagged in cases:
            for value in ENGINES:
                warned = flagged if value == 'wireshark' else []
                with self.subTest(protocol=cls.__name__, case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = cls(raw, len(raw))
                    self.assertEqual((layer.data, caught), (raw, warned))
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(cls.from_data(layer.info).data, raw)
                    self.assertEqual(caught, warned)
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(cls.from_fields(**cls._make_data(layer.info)).data, raw)  # pylint: disable=protected-access
                    self.assertEqual(caught, warned)

    def test_forces_tlv_types(self) -> None:
        self.assertFlags(load('forces').ForCES, FORCES)

    def test_ssh_packet_length(self) -> None:
        self.assertFlags(load('ssh').SSH, SSH)


class RuleTests(unittest.TestCase):
    """Each site's ``Rule`` decides it: a mutant rule moves the flag with it."""

    def test_each_site_is_one_wireshark_flag(self) -> None:
        for package, _, site, flagged, silent in RULES:
            rules = [rule for rule in load(package)._MIMIC_RULES if rule.site == site]  # pylint: disable=protected-access
            with self.subTest(site=site):
                self.assertEqual([(rule.engines, rule.verdict) for rule in rules], [(('wireshark',), 'flag')])
                self.assertEqual((rules[0].when(flagged[2]), rules[0].when(silent[2])), (True, False))
        length, = (rule for rule in load('ssh')._MIMIC_RULES if rule.site == 'packet_length')  # pylint: disable=protected-access
        self.assertEqual((length.when(32767), length.when(32768)), (False, True))

    def test_each_rule_decides_its_site(self) -> None:
        from unittest import mock

        from pcapkit.utilities.conformance import Rule, RuleSet

        for package, name, site, flagged, silent in RULES:
            protocol = load(package)
            others = [rule for rule in protocol._MIMIC_RULES if rule.site != site]  # pylint: disable=protected-access
            for mutant, flags in (
                    # Moved to Scapy, for every value: Scapy flags both, and Wireshark neither.
                    (Rule(site, 'scapy', 'flag'), {'scapy': (flagged, silent)}),
                    # Accepted: nothing flags either.
                    (Rule(site, 'wireshark', 'accept'), {})):
                for value in ENGINES:
                    for layer in (flagged, silent):
                        raw, warned, _ = layer
                        expected = [warned] if layer in flags.get(value, ()) else []
                        with self.subTest(site=site, mutant=mutant, mimic=value, warned=warned), mimic(value), \
                                mock.patch.object(protocol, '_MIMIC_RULES', RuleSet(*others, mutant)):
                            with collect_protocol_warnings() as caught:
                                getattr(protocol, name)(raw, len(raw))
                            self.assertEqual(caught, expected)


if __name__ == '__main__':
    unittest.main()
