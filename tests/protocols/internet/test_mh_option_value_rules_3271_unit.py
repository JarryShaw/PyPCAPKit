# -*- coding: utf-8 -*-
"""The Mobility Header reads on past an option value its RFC refuses, and warns (GitHub
issue #3271).

Each site is a value rule the reader can read past, kind (a) of #3234: a CGA Parameters
Collision Count other than 0, 1 or 2 (RFC 3972, section 3), an MH-LLA Option-Code other
than the MN's 2 (RFC 5568, section 6.4.4), an IPv4 Home Address prefix length of 0 (RFC
5555, section 3.1.1), an IPv6 Address/Prefix prefix length past 128 (RFC 5568, section
6.4.2), a Redirect whose K and N flags agree (RFC 6463, section 4.2) and a MAG Multipath
Binding with B and O both set (RFC 8278, section 4.1). A parse warns once and reads on,
a rebuild gives the octets back and reports what its parse did, and a construction
refuses the value. Where the RFC is silent -- an IPv4 Home Address prefix length past 32,
an Anchored Prefix, Local Prefix or Previous MAAR one past 128 (RFC 8885, sections 4.3
to 4.5) -- a construction warns too (#3234 Q5). Each refused before.

Under ``PCAPKIT_MIMIC``, Wireshark's ``packet-mip6.c`` reads the CGA Parameters, MH-LLA,
IPv4 Home Address, IPv6 Address/Prefix and Redirect values silently, and dissects no
other option here; Scapy reads the CGA Parameters and MH-LLA ones silently and has no
class for the others; dpkt reads no Mobility Header. A value the capture cuts off is a
zero the short read left, and is not reported.

Every case builds its own octets in memory and reads no capture, so this belongs to the
unit tier.

"""
from __future__ import annotations

import contextlib
import functools
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: Every value of ``PCAPKIT_MIMIC`` a site distinguishes.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv6 address, the RFC 3849 documentation prefix's.
V6 = '20010db8000000000000000000000001'
#: A CGA modifier, ``CGAType.Tag_086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08``.
MODIFIER = '086fca5e10b200c99c8ce00164277c08'


def brr(hdrlen: int, options: str) -> bytes:
    """A Binding Refresh Request, next header 59, of ``hdrlen`` carrying ``options``."""
    return bytes.fromhex(f'3b{hdrlen:02x}0000' '0000' '0000' + options)


def same(value: 'Any') -> 'Any':
    """``value`` itself."""
    return value


class Site(NamedTuple):
    """One option value rule, the octets each value takes, and what a parse reads."""

    #: The option, by ``Option`` name.
    option: 'str'
    #: Values the RFC allows.
    good: 'tuple[Any, ...]'
    #: Values it refuses or is silent on.
    bad: 'tuple[Any, ...]'
    #: The octets of a header carrying a value.
    octets: 'Callable[[Any], bytes]'
    #: What the parse holds for the value, from the option's data.
    read: 'Callable[[Any], Any]'
    #: The warning's text after the option, for a value.
    message: 'Callable[[Any], str]'
    #: Whether the RFC refuses a bad value, rather than being silent on it.
    refused: 'bool'
    #: The ``PCAPKIT_MIMIC`` values whose engine reads and builds a bad value silently.
    accepted: 'tuple[str, ...]'
    #: The keyword arguments a construction takes for a value.
    kwargs: 'Callable[[Any], dict[str, Any]]'
    #: What :attr:`read` gives for a value.
    parsed: 'Callable[[Any], Any]' = same


def redirect(flags: 'tuple[int, int]') -> bytes:
    """A Redirect of flags ``(K, N)``, its Length and addresses as they say."""
    k, n = flags
    body = V6 * k + 'c0000201' * n
    option = f'2f{2 + len(body) // 2:02x}{k << 7 | n << 6:02x}00' + body
    pad = '' if len(option) % 16 == 0 else '01020000'
    return brr((8 + (len(option) + len(pad)) // 2) // 8 - 1, option + pad)


def prefixed(code: int, maar: bool, length: int) -> bytes:
    """An RFC 8885 option of ``code`` and prefix ``length``, a Previous MAAR's if ``maar``."""
    if maar:
        return brr(5, f'{code:02x}2200{length:02x}' + V6 + V6 + '01020000')
    return brr(3, f'{code:02x}1200{length:02x}' + V6 + '01020000')


def prefix_site(option: 'str', code: int, maar: bool = False) -> 'Site':
    """An RFC 8885 option of ``code`` whose prefix length its RFC is silent past 128 on."""
    addresses = {'prefix': '2001:db8::1', 'maar': '2001:db8::1'} if maar else {'prefix': '2001:db8::1'}
    return Site(option, (0, 64, 128), (129, 255), functools.partial(prefixed, code, maar),
                lambda opt: opt.prefix_length, lambda n: f'Prefix Length: {n} exceeds 128', False, (),
                lambda n: {'prefix_length': n, **addresses})


def hoa(length: int) -> bytes:
    """An IPv4 Home Address of prefix ``length``, P and the reserved bits clear."""
    return brr(1, f'1d06{length << 10:04x}c0000201')


def cga(count: int) -> 'dict[str, Any]':
    """The keywords of a CGA Parameters option of one parameter, of Collision Count ``count``."""
    from pcapkit.const.mh.cga_type import CGAType
    from pcapkit.protocols.internet.mh.data import CGAParameter

    return {'parameters': [CGAParameter(modifier=CGAType.Tag_086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08, prefix=1,
                                        collision_count=count, public_key=b'\x30\x00', extensions=[])]}


SITES = {
    'CGA Parameters, Collision Count': Site(
        'CGA_Parameters', (0, 1, 2), (3, 255),
        lambda n: brr(4, '0c1b' + MODIFIER + '0000000000000001' + f'{n:02x}' + '3000' '010100'),
        lambda opt: opt.parameters[0].collision_count,
        lambda n: f'Collision Count: {n} is not 0, 1 or 2', True, ('wireshark', 'scapy'), cga),
    'MH-LLA, Option-Code': Site(
        'Mobility_Header_Link_Layer_Address_option', (2,), (0, 3, 255),
        lambda n: brr(2, f'0707{n:02x}001122334455' '01050000000000'),
        lambda opt: int(opt.code),
        lambda n: f'Option-Code: {n} is not 2 (MN)', True, ('wireshark', 'scapy'),
        lambda n: {'code': n, 'address': bytes.fromhex('001122334455')}),
    'IPv4 Home Address, prefix length of 0': Site(
        'IPv4_Home_Address', (1, 24, 32), (0,), hoa,
        lambda opt: opt.prefix_length,
        lambda n: f'Prefix-len: {n} is invalid', True, ('wireshark',),
        lambda n: {'prefix_length': n, 'address': '192.0.2.1'}),
    'IPv4 Home Address, prefix length past 32': Site(
        'IPv4_Home_Address', (32,), (33, 63), hoa,
        lambda opt: opt.prefix_length,
        lambda n: f'Prefix-len: {n} exceeds 32', False, ('wireshark',),
        lambda n: {'prefix_length': n, 'address': '192.0.2.1'}),
    'IPv6 Address/Prefix, prefix length': Site(
        'Mobility_Header_IPv6_Address_Prefix', (0, 64, 128), (129, 255),
        lambda n: brr(3, f'221202{n:02x}' + V6 + '01020000'),
        lambda opt: opt.prefix_length,
        lambda n: f'Prefix Length: {n} exceeds 128', True, ('wireshark',),
        lambda n: {'code': 2, 'prefix_length': n, 'address': '2001:db8::1'}),
    'Redirect, K and N': Site(
        'Redirect_Mobility_Option', ((1, 0), (0, 1)), ((1, 1), (0, 0)), redirect,
        lambda opt: (opt.ipv6 is not None, opt.ipv4 is not None),
        lambda kn: f'K and N flags: both {"set" if kn[0] else "clear"}', True, ('wireshark',),
        lambda kn: {'ipv6': '2001:db8::1' if kn[0] else None, 'ipv4': '192.0.2.1' if kn[1] else None},
        lambda kn: (bool(kn[0]), bool(kn[1]))),
    'MAG Multipath Binding, B and O': Site(
        'MAG_Multipath_Binding', (0x00, 0x80, 0x40), (0xc0,),
        lambda f: brr(1, f'3f06010001{f:02x}0000'),
        lambda opt: (opt.bulk, opt.overwrite),
        lambda f: 'B and O flags: both set', True, (),
        lambda f: {'att': 1, 'bid': 1, 'bulk': bool(f & 0x80), 'overwrite': bool(f & 0x40)},
        lambda f: (bool(f & 0x80), bool(f & 0x40))),
    'Anchored Prefix, prefix length': prefix_site('Anchored_Prefix', 65),
    'Local Prefix, prefix length': prefix_site('Local_Prefix', 66),
    'Previous MAAR, prefix length': prefix_site('Previous_MAAR', 67, maar=True),
}


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def caught() -> 'Iterator[list[warnings.WarningMessage]]':
    """Record every warning."""
    with warnings.catch_warnings(record=True) as record:
        warnings.simplefilter('always')
        yield record


def messages(record: 'list[warnings.WarningMessage]') -> 'list[str]':
    """The text of every warning in ``record``."""
    return [str(item.message) for item in record]


def expected(site: 'Site', value: 'Any') -> 'str':
    """The warning ``site`` gives for ``value``."""
    from pcapkit.const.mh.option import Option

    return f'MH: [Opt {Option[site.option]}] {site.message(value)}'


class MHOptionValueRuleTests(unittest.TestCase):
    """An option value its RFC refuses warns on parse and is refused on construction."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def parse(self, raw: bytes) -> 'tuple[Any, list[str]]':
        """``raw`` parsed as a Mobility Header, and the warnings it gave."""
        from pcapkit.protocols.internet.mh.protocol import MH

        with caught() as record:
            mh = MH(raw, len(raw))
        return mh, messages(record)

    def option(self, site: 'Site', info: 'Any') -> 'Any':
        """The ``site`` option of ``info``."""
        from pcapkit.const.mh.option import Option

        return info.options[Option[site.option]]

    def construct(self, info: 'Any') -> 'tuple[str, list[str]]':
        """The octets of a construction from ``info``, and the warnings it gave."""
        from pcapkit.protocols.internet.mh.protocol import MH

        with caught() as record:
            built = MH.from_fields(next=info.next, type=info.type, checksum=info.chksum, data=info).data
        return built.hex(), messages(record)

    def test_rfc_values_are_the_control(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, site in SITES.items():
            for value in site.good:
                raw = site.octets(value)
                with self.subTest(site=name, value=value):
                    mh, record = self.parse(raw)
                    self.assertEqual(record, [])
                    self.assertEqual(site.read(self.option(site, mh.info)), site.parsed(value))
                    self.assertEqual(MH.from_data(mh.info).data.hex(), raw.hex())
                    self.assertEqual(self.construct(mh.info), (raw.hex(), []))

    def test_parse_reads_on_and_warns_once(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, site in SITES.items():
            for value in site.bad:
                raw = site.octets(value)
                with self.subTest(site=name, value=value):
                    mh, record = self.parse(raw)
                    self.assertEqual(record, [expected(site, value)])
                    self.assertEqual(site.read(self.option(site, mh.info)), site.parsed(value))

                    with caught() as again:
                        rebuilt = MH.from_data(mh.info).data
                    self.assertEqual(rebuilt.hex(), raw.hex())
                    self.assertEqual(messages(again), record)

    def test_the_warning_is_a_protocol_warning(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.warnings import ProtocolWarning

        for name, site in SITES.items():
            raw = site.octets(site.bad[0])
            with self.subTest(site=name), caught() as record:
                MH(raw, len(raw))
            self.assertEqual([item.category for item in record], [ProtocolWarning])

    def test_under_ipv6_reads_on_without_a_refusal(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, site in SITES.items():
            raw = wire.ipv6(site.octets(site.bad[0]), nxt=135)
            with self.subTest(site=name):
                with caught():
                    with self.assertLogs('pcapkit', level='DEBUG') as logs:
                        ipv6 = IPv6(raw, len(raw))
                    rebuilt = IPv6.from_data(ipv6.info).data
                self.assertEqual([record.levelname for record in logs.records], ['WARNING'])
                self.assertEqual([type(ext) for _, ext in ipv6.extension_headers.items(multi=True)], [MH])
                self.assertEqual(rebuilt.hex(), raw.hex())

    def test_construction_refuses_what_the_rfc_refuses(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for name, site in SITES.items():
                if not site.refused or value in site.accepted:
                    continue
                for bad in site.bad:
                    with mimic(None):
                        info = self.parse(site.octets(bad))[0].info
                    with self.subTest(mimic=value, site=name, value=bad), mimic(value):
                        with self.assertRaises(ProtocolError) as refusal:
                            self.construct(info)
                        self.assertEqual(str(refusal.exception), expected(site, bad))

    def test_construction_warns_where_the_rfc_is_silent(self) -> None:
        for value in VALUES:
            for name, site in SITES.items():
                if site.refused or value in site.accepted:
                    continue
                for bad in site.bad:
                    raw = site.octets(bad)
                    with mimic(None):
                        info = self.parse(raw)[0].info
                    with self.subTest(mimic=value, site=name, value=bad), mimic(value):
                        self.assertEqual(self.construct(info), (raw.hex(), [expected(site, bad)]))

    def test_construction_from_keywords_follows_the_reader(self) -> None:
        # make() takes each value as a keyword, and the reader then holds it to its rule
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for name, site in SITES.items():
                for bad in site.bad:
                    fields = {'next': 59, 'type': Packet.Binding_Refresh_Request, 'checksum': b'\x00\x00',
                              'data': {'options': [(Option[site.option], site.kwargs(bad))]}}
                    with self.subTest(mimic=value, site=name, value=bad), mimic(value):
                        if site.refused and value not in site.accepted:
                            with self.assertRaises(ProtocolError) as refusal, caught():
                                MH.from_fields(**fields)
                            self.assertEqual(str(refusal.exception), expected(site, bad))
                            continue
                        with caught() as record:
                            built = MH.from_fields(**fields).data
                        self.assertEqual(built.hex(), site.octets(bad).hex())
                        self.assertEqual(messages(record), [] if value in site.accepted else [expected(site, bad)])

    def test_an_engine_that_reads_it_reads_and_builds_silently(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH

        for name, site in SITES.items():
            for value in site.accepted:
                for bad in site.bad:
                    raw = site.octets(bad)
                    with self.subTest(mimic=value, site=name, value=bad), mimic(value):
                        mh, record = self.parse(raw)
                        self.assertEqual(record, [])
                        with caught() as again:
                            rebuilt = MH.from_data(mh.info).data
                        self.assertEqual((rebuilt.hex(), messages(again)), (raw.hex(), []))
                        self.assertEqual(self.construct(mh.info), (raw.hex(), []))

    def test_an_engine_that_does_not_warns_as_unset(self) -> None:
        for name, site in SITES.items():
            for value in VALUES:
                if value in site.accepted:
                    continue
                raw = site.octets(site.bad[0])
                with self.subTest(mimic=value, site=name), mimic(value):
                    self.assertEqual(self.parse(raw)[1], [expected(site, site.bad[0])])

    def test_a_value_the_capture_cuts_is_not_reported(self) -> None:
        # a zero the short read left in the field is no value read
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError

        for name, site in SITES.items():
            raw = site.octets(site.good[-1])
            for cut in range(10, len(raw)):
                part = raw[:cut]
                with self.subTest(site=name, cut=cut):
                    try:
                        mh, record = self.parse(part)
                    except BaseError:  # an option cut short that does not rebuild stays refused
                        continue
                    self.assertEqual([text for text in record if 'MH: [Opt' in text], [])
                    self.assertEqual(MH.from_data(mh.info).data.hex(), part.hex())

    def test_a_value_read_before_the_cut_is_reported(self) -> None:
        # the capture ends inside the address after the prefix length, which was read
        from pcapkit.protocols.internet.mh.protocol import MH

        for name in ('IPv6 Address/Prefix, prefix length', 'Anchored Prefix, prefix length'):
            site = SITES[name]
            part = site.octets(site.bad[0])[:14]
            with self.subTest(site=name):
                mh, record = self.parse(part)
                self.assertEqual(record, [expected(site, site.bad[0])])
                self.assertEqual(site.read(self.option(site, mh.info)), site.bad[0])
                self.assertEqual(MH.from_data(mh.info).data.hex(), part.hex())

    def test_a_cut_field_that_reads_zero_parses(self) -> None:
        # the MH-LLA code and the IPv4 Home Address prefix length read zero where the capture
        # ends at their option's Length; each was refused as a cut option
        from pcapkit.const.mh.option import Option

        for name in ('MH-LLA, Option-Code', 'IPv4 Home Address, prefix length of 0'):
            site = SITES[name]
            part = site.octets(site.good[0])[:10]
            with self.subTest(site=name):
                mh, record = self.parse(part)
                self.assertEqual(record, [])
                self.assertIn(Option[site.option], mh.info.options)


if __name__ == '__main__':
    unittest.main()
