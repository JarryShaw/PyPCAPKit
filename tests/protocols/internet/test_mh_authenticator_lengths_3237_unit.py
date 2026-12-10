# -*- coding: utf-8 -*-
"""Mobility options 5 and 9 read and build at every Length their RFCs give.

GitHub issue #3237. The Binding Authorization Data option's ``Option Length`` is
its authenticator's, which RFC 6275 section 6.2.7 leaves to the authorization
procedure: 12 octets for return routability. The Mobility Message Authentication
option's counts its subtype, SPI and data, which RFC 4285 section 5 leaves to the
subtype and SPI: MN-HA's data is the first 96 bits of HMAC_SHA1 (section 5.1), so
a Length of 17, and MN-AAA's under ``HMAC_SHA1_SPI`` is HMAC_SHA1's full 20-octet
output (section 5.2, untruncated), so a Length of 25. An option's alignment
places its start and bounds no length, so each option reads and builds at every
Length its one-octet field holds, but for an authentication option with no room
for its subtype and SPI.

Each option is parsed alone and inside IPv6 as the last option of a Binding
Update, with no padding after it, rebuilt from its info and from
``info.to_dict()``, and built with ``make()`` from keywords, against the octets
those sections lay out; and cut short by the capture, which reads its missing
octets as zeros.

The Lengths each option takes here are hand-picked, and
:mod:`tests.protocols.internet.test_mh_authenticator_lengths_sweep_3237_unit` takes
every one. Every case builds its own octets in memory and reads no capture.

"""

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.utilities._harness import capture

if TYPE_CHECKING:
    from typing import Iterable

    # NOTE: A test case to the type checker alone, so that the mixin stays plain.
    _Case = unittest.TestCase
else:
    _Case = object

#: Test tier (#1958): hand-picked parse -> rebuild and make -> parse round trips; the
#: sweep of every Length is ``LATEST``, as the tier rule has it (#1732, #1958).
__tier__ = 'ALL'

#: A Binding Update's fixed fields [RFC 6275 section 6.1.7]: sequence number 1,
#: the A flag, and MAX_RR_BINDING_LIFETIME, 420 seconds [section 12], in units of 4.
BU_FIELDS = struct.pack('!HHH', 1, 0x8000, 105)
#: ``HMAC_SHA1_SPI`` [RFC 4285 section 8].
HMAC_SHA1_SPI = 3

#: Hand-picked Lengths of each option, by name: the least, one a Pad1 leads and one no
#: padding leads, as the option ends the header, and the most its field holds.
PICKED = {'Authorization_Data': (0, 1, 2, 255), 'AUTH_OPTION_TYPE': (5, 9, 10, 255)}


def _pad(count: int) -> bytes:
    """``count`` octets of padding: none, a Pad1, or a PadN [RFC 6275 sections 6.2.2 and 6.2.3]."""
    if count == 0:
        return b''
    if count == 1:
        return b'\x00'
    return bytes([1, count - 2]) + bytes(count - 2)


def _lead(body: bytes) -> int:
    """The padding before ``body`` that ends a Binding Update's header with it."""
    return -(12 + len(body)) % 8


def _bu(*options: bytes) -> bytes:
    """A Binding Update whose last option ends the header, padded before it to a multiple of eight."""
    body = b''.join(options)
    lead = _pad(_lead(body))
    return bytes([59, (12 + len(lead) + len(body)) // 8 - 1, 5, 0, 0, 0]) + BU_FIELDS + lead + body


def _bad(authenticator: bytes) -> bytes:
    """A Binding Authorization Data option, its length the authenticator's [RFC 6275 section 6.2.7]."""
    return bytes([5, len(authenticator)]) + authenticator


def _auth(subtype: int, spi: int, data: bytes) -> bytes:
    """A Mobility Message Authentication option, its length counting subtype, SPI and data.

    RFC 4285 section 5.
    """
    return bytes([9, 5 + len(data), subtype]) + spi.to_bytes(4, 'big') + data


def _ipv6(body: bytes, length: 'int | None' = None) -> bytes:
    """An IPv6 header carrying ``body``, its Payload Length ``length`` if given."""
    return (bytes([0x60, 0, 0, 0]) + struct.pack('!HBB', len(body) if length is None else length, 135, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + body)


class MHAuthenticatorLengthsMixin(_Case):
    """The checks on options 5 and 9 at their picked Lengths or at every one.

    A plain class, so only the test case each tier's module builds on it is
    collected: :class:`TestMHAuthenticatorLengths` here, and the ``LATEST``
    sweep's, which sets :attr:`sweep`.

    """

    #: Whether to take every Length of each option rather than its :data:`PICKED` ones.
    sweep = False

    def setUp(self) -> None:
        reimport_once_per_class(self)
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter('ignore')

    def _option(self, raw: bytes, code: 'object') -> 'object':
        """Parse ``raw`` alone and inside IPv6, check both rebuild, and return the option."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities import exceptions
        from pcapkit.utilities.logging import logger

        mh = MH(raw, len(raw))
        self.assertEqual(MH.from_data(mh.info).data, raw)
        self.assertEqual(MH.from_data(mh.info.to_dict()).data, raw)

        packet = _ipv6(raw)
        with capture(logger) as package, capture(exceptions.logger) as module:
            ipv6 = IPv6(packet, len(packet))
        self.assertEqual(package.messages + module.messages, [])
        self.assertEqual(IPv6.from_data(ipv6.info).data, packet)
        self.assertEqual(IPv6.from_data(ipv6.info.to_dict()).data, packet)
        (inner,) = [ext for ext in ipv6.extension_headers.values() if isinstance(ext, MH)]
        self.assertEqual(inner.info.options[code], mh.info.options[code])
        return mh.info.options[code]

    @staticmethod
    def _make(lead: int, *options: 'tuple[object, dict]') -> bytes:
        """Build a Binding Update with ``make()``, ``lead`` octets of padding first."""
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        pad = [] if lead == 0 else [(Option.Pad1, {})] if lead == 1 else [(Option.PadN, {'length': lead - 2})]
        return MH.from_fields(type=Packet.Binding_Update, next=59, checksum=b'\x00\x00', data={
            'seq': 1, 'ack': True, 'lifetime': 420, 'options': pad + list(options),
        }).data

    def lengths(self, name: str, floor: int) -> 'Iterable[int]':
        """The Lengths of option ``name`` to take: every one from ``floor``, or its :data:`PICKED` ones."""
        return range(floor, 256) if self.sweep else PICKED[name]

    def test_option_lengths_rebuild(self) -> None:
        from pcapkit.const.mh.option import Option

        # neither RFC bounds the length past the auth option's subtype and SPI
        for code, floor, build, kwargs in (
                (Option.Authorization_Data, 0, _bad, {}),
                (Option.AUTH_OPTION_TYPE, 5, lambda data: _auth(1, 0x100, data),
                 {'subtype': 1, 'spi': 0x100}),
        ):
            for length in self.lengths(code.name, floor):
                data = bytes(length - floor)
                option = build(data)
                raw = _bu(option)
                with self.subTest(option=code.name, length=length):
                    self.assertEqual(self._option(raw, code).data, data)
                    self.assertEqual(self._make(_lead(option), (code, {**kwargs, 'data': data})), raw)


class TestMHAuthenticatorLengths(MHAuthenticatorLengthsMixin, unittest.TestCase):
    """Pin options 5 and 9 parsing their RFCs' lengths and rebuilding them byte for byte."""

    def test_binding_authorization_data_takes_return_routability_length(self) -> None:
        from pcapkit.const.mh.option import Option

        code = Option.Authorization_Data
        # RFC 6275 section 5.2.6: a Nonce Indices option, 4n + 2, then the
        # option at 8n + 2 holding First (96, HMAC_SHA1 (...)), 12 octets
        authenticator = bytes(range(0xa0, 0xac))
        nonce = bytes([4, 4]) + struct.pack('!HH', 7, 9)
        raw = _bu(_pad(2), nonce, _pad(6), _bad(authenticator))
        self.assertEqual((len(raw), raw.index(bytes([5, 12])) % 8, raw[27]), (40, 2, 12))

        option = self._option(raw, code)
        self.assertEqual((option.length, option.data), (14, authenticator))
        for value in (code, int(code)):
            self.assertEqual(self._make(2, (Option.Nonce_Indices, {'home': 7, 'careof': 9}),
                                        (Option.PadN, {'length': 4}), (value, {'data': authenticator})), raw)

    def test_authentication_option_takes_rfc_4285_lengths(self) -> None:
        from pcapkit.const.mh.auth_subtype import AuthSubtype
        from pcapkit.const.mh.option import Option

        code = Option.AUTH_OPTION_TYPE
        # (subtype, SPI, data): MN-HA's First (96, HMAC_SHA1 (...)), section
        # 5.1, and MN-AAA's untruncated HMAC_SHA1 under HMAC_SHA1_SPI, section
        # 5.2; each option starts at 4n + 1 and ends the header
        for subtype, spi, data, length in ((AuthSubtype.MN_HA, 0x100, bytes(range(12)), 17),
                                           (AuthSubtype.MN_AAA, HMAC_SHA1_SPI, bytes(range(20)), 25)):
            raw = _bu(_auth(subtype, spi, data))
            with self.subTest(subtype=subtype.name):
                self.assertEqual(((len(raw) - length - 2) % 4, raw[-length - 1]), (1, length))
                option = self._option(raw, code)
                self.assertEqual((option.length, option.subtype, option.spi, option.data),
                                 (length + 2, subtype, spi, data))
                for value in (subtype, int(subtype)):
                    self.assertEqual(self._make(1, (code, {'subtype': value, 'spi': spi, 'data': data})), raw)

    def test_auth_option_without_room_for_its_spi_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities import exceptions
        from pcapkit.utilities.exceptions import BaseError
        from pcapkit.utilities.logging import logger

        # RFC 4285 section 5: the length counts a 1-octet subtype and a
        # 4-octet SPI, so one under 5 cannot hold them
        for length in range(5):
            raw = _bu(bytes([9, length]) + bytes([1, 0, 0, 1, 0])[:length])
            with self.subTest(length=length):
                with self.assertRaises(BaseError):
                    MH(raw, len(raw))
                packet = _ipv6(raw)
                with capture(logger) as package, capture(exceptions.logger) as module:
                    ipv6 = IPv6(packet, len(packet))
                self.assertEqual(package.messages + module.messages, [])
                self.assertIsInstance(ipv6.payload, Raw)
                self.assertEqual(IPv6.from_data(ipv6.info).data, packet)

    def test_options_cut_short_by_the_capture_are_kept(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH

        # each option at its RFC length, cut inside its authenticator or data
        for code, option, tail in ((Option.Authorization_Data, _bad(bytes(range(0xa0, 0xac))), 12),
                                   (Option.AUTH_OPTION_TYPE, _auth(1, 0x100, bytes(range(12))), 12)):
            raw = _bu(option)
            for cut in (1, 4, tail - 1):
                captured = raw[:-cut]
                with self.subTest(option=code.name, cut=cut):
                    mh = MH(captured, len(captured))
                    self.assertEqual(mh.info.options[code].data, option[-tail:-cut] + bytes(cut))
                    self.assertEqual(MH.from_data(mh.info).data[:len(captured)], captured)
                    packet = _ipv6(captured, len(raw))
                    ipv6 = IPv6(packet, len(packet))
                    (inner,) = [ext for ext in ipv6.extension_headers.values() if isinstance(ext, MH)]
                    self.assertEqual(inner.info.options[code], mh.info.options[code])
                    self.assertEqual(IPv6.from_data(ipv6.info).data, packet)

    def test_makers_refuse_only_an_option_length_past_one_octet(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        mh = MH.__new__(MH)
        self.assertEqual(mh._make_opt_bad(Option.Authorization_Data, data=bytes(255)).length, 255)
        self.assertEqual(mh._make_opt_auth(Option.AUTH_OPTION_TYPE, data=bytes(250)).length, 255)
        for maker, code, size in ((mh._make_opt_bad, Option.Authorization_Data, 256),
                                  (mh._make_opt_auth, Option.AUTH_OPTION_TYPE, 251)):
            with self.subTest(option=code.name):
                with self.assertRaisesRegex(ProtocolError, r'^MH: invalid Option Length: 256$'):
                    maker(code, data=bytes(size))


if __name__ == '__main__':
    unittest.main()
