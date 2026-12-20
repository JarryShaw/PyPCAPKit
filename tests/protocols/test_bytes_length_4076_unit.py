# -*- coding: utf-8 -*-
"""A parse given :obj:`bytes` reads them to ``length``, as it reads a stream holding them (#4076).

Given octets past ``length``, a protocol parsed all of them from :obj:`bytes`, where it
read ``length`` of them from a stream. Given a negative ``length``, a family base peeked
all but the last ``-length`` octets of :obj:`bytes`, where it read all of a stream, so
IGMP and STP picked their member from fewer octets than a stream gave them.

"""

from __future__ import annotations

import importlib
import io
import sys
import unittest
import warnings
from typing import TYPE_CHECKING

from pcapkit.protocols.application.rstp.protocol import RSTP
from pcapkit.protocols.application.stp.protocol import STP
from pcapkit.protocols.application.stpv0.protocol import STPv0
from pcapkit.protocols.internet.igmp.protocol import IGMP
from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
from pcapkit.protocols.internet.igmpv3.protocol import IGMPv3
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
from pcapkit.protocols.misc.raw.protocol import Raw

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): the parse every protocol given bytes reads through.
__tier__ = 'ALL'

with warnings.catch_warnings():
    warnings.simplefilter('ignore')
    #: The issue's packet: an IPv4 header of 20 octets and a payload of 8.
    PACKET = bytes(IPv4(payload=b'\x00' * 8))

#: A message of each member that the octets past a negative ``length`` decide, by base.
MESSAGES = {
    'IGMPv1 query': (IGMP, IGMPv1, b'\x11\x00' + bytes(6)),
    'IGMPv3 query': (IGMP, IGMPv3, b'\x11\x0a' + bytes(10)),
    'TCN BPDU': (STP, STPv0, b'\x00\x00\x00\x80'),
    'Configuration BPDU': (STP, STPv0, b'\x00\x00\x00\x00' + bytes(31)),
    'RST BPDU': (STP, RSTP, b'\x00\x00\x02\x02' + bytes(32)),
}  # type: dict[str, tuple[type, type, bytes]]

#: A ``length`` that :meth:`io.BytesIO.read` refuses with :exc:`OverflowError` (#1975).
PAST_MAXSIZE = sys.maxsize + 1


def current(klass: 'type') -> 'type':
    """``klass`` from the module :data:`sys.modules` holds, where IGMP and STP look up their members.

    Under plain :mod:`unittest`, a module run earlier may purge and re-import :mod:`pcapkit`. A
    base bound at load time then picks the new import's member, no subclass of it, and never
    initialises it (#981).

    """
    return getattr(importlib.import_module(klass.__module__), klass.__qualname__)


def outcome(call: 'Callable[[], Any]') -> 'tuple[Any, ...]':
    """What a parse gives: the class, octets and info built, or the error raised."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            made = call()
        except Exception as error:  # pylint: disable=broad-except
            return type(error), str(error)
    return type(made), made.data, made.info


class BytesToLengthTests(unittest.TestCase):
    """:obj:`bytes` past ``length`` parse as a stream holding them does."""

    def test_ipv4_payload(self) -> None:
        """The issue's reproduction: a ``length`` of 24 leaves a payload of 4 octets."""
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            given = IPv4(PACKET, 24)
            streamed = IPv4(io.BytesIO(PACKET), 24)
        self.assertEqual(len(PACKET), 28)
        self.assertEqual(bytes(given.payload), b'\x00' * 4)
        self.assertEqual(bytes(given.payload), bytes(streamed.payload))
        self.assertEqual(outcome(lambda: IPv4(PACKET, 24)), outcome(lambda: IPv4(io.BytesIO(PACKET), 24)))

    def test_overriding_readers(self) -> None:
        """Raw and IP_Pseudo, which read the octets themselves, read them to ``length`` too."""
        pseudo = bytes(IP_Pseudo.from_fields(src='192.0.2.1', dst='192.0.2.2', protocol=17, upper_length=8))
        for klass, octets, length in ((Raw, PACKET, 24), (IP_Pseudo, pseudo + b'\x00', 12)):
            with self.subTest(klass.__name__):
                made = outcome(lambda: klass(octets, length))  # pylint: disable=cell-var-from-loop
                self.assertEqual(made, outcome(lambda: klass(io.BytesIO(octets), length)))  # pylint: disable=cell-var-from-loop
                self.assertEqual(made[:2], (klass, octets[:length]))


class NegativeLengthPeekTests(unittest.TestCase):
    """A family base given :obj:`bytes` and a negative ``length`` peeks all of them."""

    def test_member(self) -> None:
        """IGMP and STP pick from :obj:`bytes` the member they pick from a stream."""
        for name, (base, member, octets) in MESSAGES.items():
            base, member = current(base), current(member)
            for length in (-1, -3):
                with self.subTest(name, length=length):
                    self.assertIs(type(base.__new__(base, octets, length)), member)
                    self.assertIs(type(base.__new__(base, io.BytesIO(octets), length)), member)
                    self.assertEqual(outcome(lambda: base(octets, length)),  # pylint: disable=cell-var-from-loop
                                     outcome(lambda: base(io.BytesIO(octets), length)))  # pylint: disable=cell-var-from-loop


class LengthPastMaxsizeTests(unittest.TestCase):
    """:obj:`bytes` given a ``length`` past :data:`sys.maxsize` read the octets they hold."""

    def test_reads_the_octets_held(self) -> None:
        """Raw keeps every octet, and IGMP and STP peek them all to pick their member."""
        self.assertEqual(outcome(lambda: Raw(PACKET, PAST_MAXSIZE))[:2], (Raw, PACKET))
        for name, (base, member, octets) in MESSAGES.items():
            base, member = current(base), current(member)
            with self.subTest(name):
                self.assertIs(type(base.__new__(base, octets, PAST_MAXSIZE)), member)

    def test_parses_as_their_count(self) -> None:
        """A parse given such a ``length`` is the one given ``len(octets)``."""
        # NOTE: Not IGMP, whose members classify a message by the length given.
        cases = [(IPv4, PACKET), (Raw, PACKET)]
        cases += [(current(base), octets) for base, _, octets in MESSAGES.values() if base is STP]
        for klass, octets in cases:
            with self.subTest(klass.__name__, size=len(octets)):
                self.assertEqual(outcome(lambda: klass(octets, PAST_MAXSIZE)),  # pylint: disable=cell-var-from-loop
                                 outcome(lambda: klass(octets, len(octets))))  # pylint: disable=cell-var-from-loop


if __name__ == '__main__':
    unittest.main()
