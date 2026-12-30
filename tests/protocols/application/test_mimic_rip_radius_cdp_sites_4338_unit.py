# -*- coding: utf-8 -*-
"""GitHub issue #4338: RIP's, RIPng's, RADIUS's and CDP's engine choices read their ``mimic`` modules.

Each choice the protocol modules made by ``config.MIMIC`` or by an engine's
arithmetic is now made in a ``mimic`` module: the Wireshark replays of RIP and
RIPng, the ``'replay'`` sites, RADIUS's capture cut under Scapy, the ``'cut'``
site, and the padding CDP's checksum covers. Each must give what the old code gave,
for every input below and every :envvar:`PCAPKIT_MIMIC` value. The ``old_*``
functions are the base's expressions, copied verbatim but for ``config.MIMIC``,
which they take as ``engine``, ``self``'s octets and alias, which they take as
arguments, and ``report``, whose message and site key they record.

"""
import itertools
import random
import unittest
import warnings

from tests._support import VALUES, mimic

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The base's ``const`` values the old code read.
RIP_HEADER_LENGTH = 4
RIP_ENTRY_LENGTH = 20
RIP_AUTHENTICATION = 0xFFFF
RIP_IP_FAMILIES = frozenset({0, 2})
RADIUS_WIRESHARK_MINIMUM = {
    'vsa': 4,
    'extended': 1,
    'long_extended': 2,
    'evs': 4,
}
RADIUS_WIRESHARK_CODES = frozenset((*range(1, 14), *range(21, 28), *range(29, 35), *range(40, 46), 50, 51,
                                    *range(129, 133)))
#: The base's ``MIMIC_PADDING``, by carrier and engine.
OLD_PADDING = {('other', 'wireshark'): 0x80, ('other', 'scapy'): 0x81, ('ppp', 'wireshark'): 0x80}


class OldRIP:
    """The base's ``RIP._flag_wireshark`` and ``RIP._wireshark_throws``, and
    ``RIPng._flag_wireshark`` as ``flag_ripng``."""

    def __init__(self, alias, data):
        self.alias, self._data, self.found = alias, data, []

    def report(self, message, *, refused, verdict):  # pylint: disable=unused-argument
        self.found.append((message, verdict))

    def _flag_wireshark(self, engine, length):
        if engine != 'wireshark':
            return
        data = self._data
        total = len(data) if length is None else length
        if self._wireshark_throws(0, 2, total):
            return
        offset, trailer, authenticated = RIP_HEADER_LENGTH, 0, False
        while total - offset > trailer:
            if self._wireshark_throws(offset, offset + 2, total):
                return
            family = int.from_bytes(data[offset:offset + 2], 'big')
            if family == RIP_AUTHENTICATION and offset == RIP_HEADER_LENGTH:
                if self._wireshark_throws(offset + 2, offset + 4, total):
                    return
                kind = int.from_bytes(data[offset + 2:offset + 4], 'big')
                if kind == 2 and self._wireshark_throws(offset + 4, offset + RIP_ENTRY_LENGTH, total):
                    return
                if kind == 3:
                    if any(self._wireshark_throws(offset + start, offset + end, total)
                           for start, end in ((4, 6), (6, 7), (7, 8), (8, 12), (12, 20))):
                        return
                    digest = offset + int.from_bytes(data[offset + 4:offset + 6], 'big')
                    if self._wireshark_throws(digest, digest + 16, total):
                        return
                    trailer = data[offset + 7]
                authenticated = True
            elif family in RIP_IP_FAMILIES:
                if self._wireshark_throws(offset + 16, offset + RIP_ENTRY_LENGTH, total):
                    return
            elif not (family == RIP_AUTHENTICATION and authenticated and total - offset == RIP_ENTRY_LENGTH):
                self.report(f'{self.alias}: octet {offset}: unknown address family {family}, which Wireshark flags',
                            refused=None, verdict='family')
                if self._wireshark_throws(offset, offset + RIP_ENTRY_LENGTH, total):
                    return
            offset += RIP_ENTRY_LENGTH

    def _wireshark_throws(self, start, end, total):
        held = min(len(self._data), total)
        bound = start if start > held else end
        if bound <= held:
            return False
        if bound > total:
            self.report(f'{self.alias}: a read of octets {start} to {end - 1} runs past the {total}-octet '
                        'message, which Wireshark marks malformed', refused=None,
                        verdict='malformed')
        return True

    def flag_ripng(self, engine, length):
        if engine != 'wireshark':
            return
        total = len(self._data) if length is None else length
        if self._wireshark_throws(0, 2, total) or self._wireshark_throws(2, RIP_HEADER_LENGTH, total):
            return
        for offset in range(RIP_HEADER_LENGTH, total, RIP_ENTRY_LENGTH):
            if self._wireshark_throws(offset, offset + RIP_ENTRY_LENGTH, total):
                return


def old_cover(engine, ppp, octets):
    high = OLD_PADDING.get(('ppp' if ppp else 'other', engine)) if len(octets) % 2 else None
    if high is None:
        return octets
    last = octets[-1]
    return octets[:-1] + (bytes((0xFF, last - 1)) if last >= high else bytes((0x00, last)))


def messages():
    """RIP messages reaching each branch of the replays: route entries of each IP
    family, entries of an unknown family, authentication entries of each type and
    of types it does not know, with Auth Data Lens and trailer lengths inside, at and
    past the message, trailers with and without authentication ahead of them, and
    every cut of each."""
    rng = random.Random(4338)
    route = b'\x00\x02\x00\x00' + bytes((10, 0, 0, 1)) + bytes(8) + b'\x00\x00\x00\x01'
    unspecified = bytes(20)
    unknown = b'\x00\x07' + bytes(18)
    trailer = b'\xff\xff\x00\x01' + bytes(16)
    auths = [b'\xff\xff\x00\x02' + b'secretpassword!!', b'\xff\xff\x00\x01' + bytes(16),
             b'\xff\xff\x00\x00' + bytes(16), b'\xff\xff\x00\x04' + bytes((0, 4, 1, 16)) + bytes(12)]
    for size, length in itertools.product((0, 4, 24, 44, 64, 0xFFFF), (0, 16, 20, 40, 255)):
        auths.append(b'\xff\xff\x00\x03' + size.to_bytes(2, 'big') + b'\x01' + bytes((length,)) + bytes(12))
    bodies = [b'', route, unknown, trailer, route + unknown, unknown + route, route * 26, unspecified,
              unspecified + route, route + trailer, unknown + trailer, route + trailer + route]
    for auth in auths:
        bodies += [auth, auth + route, auth + trailer, auth + route + trailer, auth + unknown + trailer,
                   auth + route + b'\xff\xff' + bytes(10), auth + trailer + trailer]
    for body in bodies:
        whole = b'\x02\x02\x00\x00' + body
        for cut in range(len(whole) + 1):
            yield whole[:cut]
    for _ in range(300):
        yield bytes(rng.randrange(256) for _ in range(rng.randrange(80)))


def lengths(data):
    """The lengths on the wire the replays are given for ``data``: none, and
    around its own."""
    return (None, 0, 1, 3, len(data), len(data) + 1, len(data) + 16, len(data) + 20, max(len(data) - 1, 0))


class TestRIP(unittest.TestCase):
    """The ``'replay'`` sites flag what the base's replays reported, in order, at the same sites."""

    def check(self, replay, old_flag) -> 'None':
        from pcapkit.protocols.application.rip.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        cases = tuple(messages())
        self.assertGreater(len(cases), 5000)
        reached = set()
        for value in VALUES:
            with mimic(value):
                for data in cases:
                    for length in lengths(data):
                        old = OldRIP('RIP', data)
                        old_flag(old, value, length)
                        total = len(data) if length is None else length
                        new = engine_verdict(replay, 'RIP', data, total)
                        if value != 'wireshark':
                            self.assertIsNone(new)
                            continue
                        got = [(message, site.key) for message, site in new]
                        if got != old.found:
                            self.fail(f'{data.hex()} {length}: {got} != {old.found}')
                        self.assertTrue(all(site is MIMIC_RULES[site.key] for _, site in new))
                        reached.update(key for _, key in got)
        return reached

    def test_rip(self) -> 'None':
        from pcapkit.protocols.application.rip.mimic import MIMIC_RULES

        self.assertEqual(self.check(MIMIC_RULES.replay, OldRIP._flag_wireshark), {'family', 'malformed'})

    def test_ripng(self) -> 'None':
        from pcapkit.protocols.application.ripng.mimic import MIMIC_RULES

        self.assertEqual(self.check(MIMIC_RULES.replay, OldRIP.flag_ripng), {'malformed'})

    def test_through_the_reader(self) -> 'None':
        """``_flag_engine`` warns each flag, as the base's ``report`` calls did."""
        from pcapkit.protocols.application.rip.mimic import MIMIC_RULES
        from pcapkit.protocols.application.ripv2.protocol import RIPv2

        message = RIPv2(b'\x02\x02\x00\x00')
        for value in VALUES:
            with mimic(value):
                for data in tuple(messages())[::11]:
                    for length in lengths(data)[::2]:
                        message._data = data  # pylint: disable=protected-access
                        old = OldRIP(message.alias, data)
                        old._flag_wireshark(value, length)  # pylint: disable=protected-access
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            message._flag_engine(MIMIC_RULES.replay, length)  # pylint: disable=protected-access
                        with self.subTest(value=value, data=data.hex(), length=length):
                            self.assertEqual([str(item.message) for item in caught],
                                             [text for text, _ in old.found])


class TestRADIUS(unittest.TestCase):
    """RADIUS reads a Length past its datagram as a cut under Scapy alone, and its
    Wireshark facts are the base's."""

    def test_cut(self) -> 'None':
        from pcapkit.corekit.schema.short_read import cut_pending
        from pcapkit.protocols.application.radius.mimic import MIMIC_RULES
        from pcapkit.protocols.application.radius.schema import RADIUS
        from pcapkit.utilities.conformance import engine_verdict

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                self.assertEqual(engine_verdict(MIMIC_RULES.cut) == 'accept', value == 'scapy')
                packet = {}  # type: dict
                RADIUS.pre_unpack(packet)
                self.assertEqual(cut_pending(packet), value == 'scapy')

    def test_facts(self) -> 'None':
        from pcapkit.protocols.application.radius import const
        from pcapkit.protocols.application.radius import mimic as module

        self.assertEqual(module.RADIUS_WIRESHARK_MINIMUM, RADIUS_WIRESHARK_MINIMUM)
        self.assertEqual(module.RADIUS_WIRESHARK_CODES, RADIUS_WIRESHARK_CODES)
        self.assertFalse(hasattr(const, 'RADIUS_WIRESHARK_MINIMUM') or hasattr(const, 'RADIUS_WIRESHARK_CODES'))


class TestCDP(unittest.TestCase):
    """The octets CDP's checksum covers, as the base padded them."""

    def test_pad_odd(self) -> 'None':
        from pcapkit.protocols.application.cdp.mimic import _pad_odd

        for high, last in itertools.product((0x80, 0x81), range(256)):
            with self.subTest(high=high, last=last):
                octets = b'\x01\x02' + bytes((last,))
                self.assertEqual(_pad_odd(octets, high), old_cover('wireshark' if high == 0x80 else 'scapy',
                                                                   False, octets))

    def test_cover(self) -> 'None':
        from pcapkit.protocols.application.cdp.protocol import _cover

        class Layer:  # pylint: disable=too-few-public-methods
            """A layer of a carrier, as ``CDP.read`` records it."""

            def __init__(self, ppp):
                self._ppp = ppp

        for value in VALUES:
            with mimic(value):
                for ppp, size, last in itertools.product((False, True), (1, 2, 3, 4), (0x00, 0x7F, 0x80, 0x81, 0xFF)):
                    octets = bytes(size - 1) + bytes((last,))
                    with self.subTest(value=value, ppp=ppp, octets=octets.hex()):
                        self.assertEqual(_cover(Layer(ppp), octets, None, None).data,  # type: ignore[arg-type]
                                         old_cover(value, ppp, octets))


class TestPlacement(unittest.TestCase):
    """The replays live in the ``mimic`` modules alone."""

    def test_old_homes(self) -> 'None':
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripng.protocol import RIPng

        self.assertFalse(any(hasattr(RIP, name) for name in ('_flag_wireshark', '_wireshark_throws')))
        self.assertNotIn('_flag_wireshark', vars(RIPng))


if __name__ == '__main__':
    unittest.main()
