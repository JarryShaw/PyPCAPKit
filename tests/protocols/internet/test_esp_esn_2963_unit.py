# -*- coding: utf-8 -*-
"""GitHub issue #2963: ESP's Extended Sequence Numbers, and RFC 8750's implicit IV suites.

=========================== ================================================================
Class                       Pins
=========================== ================================================================
``WindowTests``             RFC 4303 Appendix A2.2's ``Seqh``, both cases and their edges, and
                            Appendix A2.1's update of ``T``
``IntegrityTests``          the high-order bits after the trailer (RFC 4303 s3.3.2.1), with
                            the ICV recomputed here by ``hmac``, across a subspace boundary
``KnownAnswerTests``        draft-mcgrew-gcm-test-01's ESN packets, every one; the CCM,
                            ChaCha20-Poly1305, GMAC and CMAC framing recomputed from RFC 4309
                            s5, RFC 7634 s2.1, RFC 4543 s3.3 and RFC 4303 s3.3.2.1
``ImplicitIVTests``         RFC 8750's suites: the table rows, and the nonce of its Figures
                            1 and 2, recomputed here
=========================== ================================================================

No published vector frames an ESN under AES-CCM, ChaCha20-Poly1305 or an implicit IV,
so those packets are computed in the test with cryptography's primitives from each RFC's
own nonce and associated data layout, independently of pcapkit.

"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import os
import struct
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the round trips and known answers run on every interpreter, as
#: #2958's do, and cryptography's releases vary by interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


def _cryptography_imports() -> bool:
    """Whether cryptography is installed and its compiled binding loads (#3201)."""
    if importlib.util.find_spec('cryptography') is None:
        return False
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # pylint: disable=import-outside-toplevel,unused-import
    except ImportError:
        return False
    return True


HAS_CRYPTO = _cryptography_imports()

#: One subspace of sequence numbers, 2**32.
SUBSPACE = 1 << 32


def hx(value: str) -> bytes:
    """Decode a whitespace-formatted hex string, as the RFCs print them."""
    return bytes.fromhex(''.join(value.split()))


#: Inner IPv4/TCP datagram the round trips protect.
INNER_TCP = hx('''
    45000028 00010000 4006f97e c0a80101 c0a80102
    00140050 00000000 00000000 50022000 00000000''')

#: HMAC-SHA2-256-128's key.
HMAC_KEY = bytes(range(32))

#: draft-mcgrew-gcm-test-01 s4 -- every AES-GCM-ESP packet with an 8-octet ``seq``:
#: (key, nonce, seq, plaintext, packet). The nonce is the salt, then the packet's IV.
GCM_ESN_VECTORS = (
    ('4c80cdefbb5d10da906ac73c3613a634', '2e443b684956ed7e3b244cfe', 0x8765432100000000,
     '45000048699a000080114db7c0a80102c0a801010a9bf15638d301000001000000000000045f736970'
     '045f756470037369700963796265726369747902646b000021000101020201',
     '00004321000000004956ed7e3b244cfefecf537e729d5b07dc30df528dd22b768d1b98736696a6fd34'
     '8509fa13ceac34cfa2436f14a3f3cf65925bf1f4a13c5d15b21e1884f5ff6247aeabb786b93bce61bc'
     '17d768fd9732459018148f6cbe722fd04796562dfdb4'),
    ('3de09874b388e6491988d0c3607eae1f', '57690e434e280000a2fca1a3', 0x1010101010101010,
     '4500003c99c300008001cb7c40679318010101010800085c020043006162636465666768696a6b6c6d'
     '6e6f707172737475767761626364656667686901020201',
     '42f67e3f101010104e280000a2fca1a3fba2caa4853cf9f0f22cb10d86dd83b0fec75691cf1a04b00d'
     '1138ec9c35791765acbd8701ad79845bf9fe3fba487bc91755e6662b4c8d0d1f5e22739530320ae0d7'
     '31cc978ecafaeae88f00e80d6e48'),
    ('3de09874b388e6491988d0c3607eae1f', '57690e434e280000a2fca1a3', 0x1010101010101010,
     '4500001c42a200008001441f406793b6e00000020a00f5ff01020201',
     '42f67e3f101010104e280000a2fca1a3fba2ca845e5df9f0f22c3e6e86dd831e1fc65792cd1af9130e'
     '1379ed369f071f35e034be95f112e4e7d05d35'),
    ('abbccddef00112233445566778899aab', 'decaf888cafedebaceface74', 0x0000000000000001,
     '4500004933ba00007f119106c3fb1d10c2b1d326c02831ce0035dd7b800302d500004e20001e8c18d7'
     '5b81dc91baa0476b91b924b280389d92c963bac046ec959b6266c04722b14923010101',
     '0000010000000001cafedebaceface7418a6fd42f72cbf4ab2a2ea901f73d814e3e7f243d95412e1c3'
     '49c1d2fbec168f9190feebaf2cb01984e65863965d7472b79da345e0e780191f0d2f0e0f496c226f21'
     '27b27db35724e7845d68651f57e65f354f75ff17015769623436'),
    ('abbccddef00112233445566778899aababbccddef00112233445566778899aab',
     '73616c74616e640169766563', 0x156f3126dd0db99b,
     '45080028732c00004006e9f90a0106120a01038f06b88023dd6bafbecb71260250101f646d540001',
     '17405e67dd0db99b616e640169766563f2d69ecdbd5a0d5b8d5ef38bad4da58d1f278fde98ef67549d'
     '524a3018d9a57ff4d3a31ce673119e451626c2415771e3b7eebca614c89b35'),
    ('3de09874b388e6491988d0c3607eae1f', '57690e434e280000a2fca1a3', 0x1010101010101010,
     '45000049333e00007f119182c3fb1d10c2b1d326c02831ce0035cb458003025b000001e0001e8c18d6'
     '5759d52284a0352c71475c8880391c764d6e5ee0496b325ae270c03899493915010101',
     '42f67e3f101010104e280000a2fca1a3fba2cad12fc1f9f00d3cebf305410db83d7784b607323d220f'
     '24b0a97d54182800cadb0f68d99ef0e0c0c89ae9bea8884e52d65bc1afd0740f742444747b5b39ab53'
     '3163aad4550ee5160975cdb608c5769189609763b8e18caa81e2'),
    ('abbccddef00112233445566778899aababbccddef00112233445566778899aab',
     '73616c74616e640169766563', 0x156f3126dd0db99b,
     '636973636f0172756c657301746865016e6574776501646566696e6501746865746563686e6f6c6f67'
     '696573017468617477696c6c01646566696e65746f6d6f72726f7701020201',
     '17405e67dd0db99b616e640169766563d4b7ed86a1777f2ea13d6973d324c69e7b43f826fb56831226'
     '508bebd2dceb18d0a6df10e5487df074113e14c641024e3e6773d91a62ee429b043a10e3efe6b012a4'
     '9363412364f8c0cac587f249e56b11e24f30e44ccc76'),
    ('abbccddef00112233445566778899aab', 'decaf888cafedebaceface74', 0x0000000000000001,
     '746f016265016f72016e6f7401746f0162650001',
     '0000010000000001cafedebaceface7429c9fc69a197d038ccdd14e2ddfcaa0543332164412503524'
     '303ed3c6c5f283843af8c3e'),
    ('6c6567616c697a656d6172696a75616e61616e64646f69746265666f72656961',
     '7475726e333021696765746d', 0xffffffffffffffff,
     '45000030da3a00008001df3bc0a80005c0a800010800c6cd020007006162636465666768696a6b6c6d'
     '6e6f707172737401020201',
     '796b6963ffffffff333021696765746df97ab2aa356d8edce17644ac8c78e25dd24dedbb29ebf1b64a'
     '274b39b49c3a864cd3d78ca4ae68a32b42458fb57dbe821dcc63b9d0937ba2945f669368661a329fb4'
     'c053'),
    ('3de09874b388e6491988d0c3607eae1f', '57690e434e280000a2fca1a3', 0x1010101010101010,
     '45000030da3a00008001df3bc0a80005c0a800010800c6cd020007006162636465666768696a6b6c6d'
     '6e6f707172737401020201',
     '3f7ef642101010104e280000a2fca1a3fba2caa8c6c5f9f0f22ca54a061210ad3f6e5791cf1aca210d'
     '117cec9c35791765acbd8701ad79845bf9fe3fba487bc96321930684eecadb56912546e7a95c9740d7'
     'cb05'),
    ('4c80cdefbb5d10da906ac73c3613a634', '22433c644855ec7d3a234bfd', 0x8765432100000007,
     '0800c6cd020007006162636465666768696a6b6c6d6e6f707172737401020201',
     '00004321000000074855ec7d3a234bfd74752e8aeb5d873cd7c0f4acc36c4bff84b7d7b98f0ca8b6ac'
     'da6894bc619069ef9cbc28fe1b56a7c4e0d58c86cd2bc0'),
)

#: RFC 8750's suites and the explicit IV suites each derives from.
IIV_BASES = (('ENCR_AES_CCM_8_IIV', 'ENCR_AES_CCM_8'), ('ENCR_AES_GCM_16_IIV', 'ENCR_AES_GCM_16'),
             ('ENCR_CHACHA20_POLY1305_IIV', 'ENCR_CHACHA20_POLY1305'))


def null_hmac_packet(spi: int, full: int, inner: bytes = INNER_TCP, *, next_: int = 4,
                     esn: bool = True, key: bytes = HMAC_KEY) -> bytes:
    """An ENCR_NULL ESP packet under HMAC-SHA2-256-128, built here from RFC 4303 alone.

    The ICV covers the SPI, the low-order sequence number, the body and trailer, then
    the high-order sequence number under ESN, as s3.3.2.1 step 4 orders them.

    """
    pad_len = -(len(inner) + 2) % 4
    body = inner + bytes(range(1, pad_len + 1)) + bytes([pad_len, next_])
    header = struct.pack('!II', spi, full % SUBSPACE)
    high = struct.pack('!I', full // SUBSPACE) if esn else b''
    return header + body + hmac.new(key, header + body + high, hashlib.sha256).digest()[:16]


def ipv4(packet: bytes, ident: int = 0) -> bytes:
    """Carry an ESP packet in an IPv4 datagram, its header checksummed."""
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(packet), ident, 0, 64, 50, 0,
                         bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
    words = sum(struct.unpack('!10H', header))
    words = (words & 0xFFFF) + (words >> 16)
    return header[:10] + struct.pack('!H', ~words & 0xFFFF) + header[12:] + packet


def pcap(case: 'unittest.TestCase', packets: 'list[bytes]') -> str:
    """Write each ESP packet as an Ethernet/IPv4 frame of a PCAP file ``case`` removes."""
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-esn-')
    case.addCleanup(tmpdir.cleanup)
    path = os.path.join(tmpdir.name, 'esn.pcap')
    with open(path, 'wb') as file:
        # little endian, v2.4, LINKTYPE_ETHERNET
        file.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for index, packet in enumerate(packets):
            frame = bytes.fromhex('001122334455 66778899aabb 0800') + ipv4(packet, index)
            file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)
    return path


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class WindowTests(unittest.TestCase):
    """RFC 4303 Appendix A2: which subspace a packet falls in, and what moves ``T``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def association(self, seq: int = 0, **kwargs: 'Any') -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        return SecurityAssociation(spi=1, esn=True, seq=seq, **kwargs)

    def test_defaults(self) -> None:
        """An SA starts as RFC 4303 s3.4.3 has a receiver start: no ESN, T of 0, W of 64."""
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation

        sa = SecurityAssociation(spi=1)
        self.assertEqual((sa.esn, sa.seq, sa.window), (False, 0, 64))
        # without ESN the Sequence Number field is the whole number
        for seq in (0, 1, 0xFFFFFFFF):
            with self.subTest(seq=seq):
                self.assertEqual(sa.extend(seq), seq)

    def test_case_a(self) -> None:
        """Tl >= W - 1: at or above Bl is this subspace, below it the next."""
        sa = self.association((5 << 32) | 1000)
        bottom = 1000 - 64 + 1
        for seq, high in ((bottom, 5), (1000, 5), (1001, 5), (0xFFFFFFFF, 5),
                          (bottom - 1, 6), (0, 6)):
            with self.subTest(seq=seq):
                self.assertEqual(sa.extend(seq), (high << 32) | seq)

    def test_case_b(self) -> None:
        """Tl < W - 1: at or above Bl is the previous subspace, below it this one."""
        sa = self.association((5 << 32) | 10)
        bottom = 10 - 64 + 1 + SUBSPACE
        for seq, high in ((bottom, 4), (0xFFFFFFFF, 4), (bottom - 1, 5), (0, 5), (10, 5),
                          (11, 5)):
            with self.subTest(seq=seq):
                self.assertEqual(sa.extend(seq), (high << 32) | seq)

    def test_the_cases_meet_at_w_minus_one(self) -> None:
        sa = self.association((5 << 32) | 63)        # case A, Bl = 0
        self.assertEqual(sa.extend(0xFFFFFFFF), (5 << 32) | 0xFFFFFFFF)
        self.assertEqual(sa.extend(0), 5 << 32)
        sa = self.association((5 << 32) | 62)        # case B, Bl = 2**32 - 1
        self.assertEqual(sa.extend(0xFFFFFFFF), (4 << 32) | 0xFFFFFFFF)
        self.assertEqual(sa.extend(0), 5 << 32)

    def test_the_window_size_moves_bl(self) -> None:
        for window, high in ((64, 2), (1, 3), (0x80000000, 2)):
            with self.subTest(window=window):
                self.assertEqual(self.association((2 << 32) | 100, window=window).extend(99),
                                 (high << 32) | 99)

    def test_seqh_is_computed_modulo_two_to_the_32(self) -> None:
        """Appendix A2.3: the arithmetic is mod 2**32, at both ends of the 64-bit space."""
        self.assertEqual(self.association(0).extend(0xFFFFFFF0), 0xFFFFFFFFFFFFFFF0)
        self.assertEqual(self.association(0xFFFFFFFFFFFFFFFF).extend(0), 0)

    def test_advance_only_moves_up(self) -> None:
        """Appendix A2.1: T moves to a packet above it, and a late one leaves it be."""
        sa = self.association(100)
        sa.advance(SUBSPACE + 5)
        self.assertEqual(sa.seq, SUBSPACE + 5)
        sa.advance(SUBSPACE - 3)
        self.assertEqual(sa.seq, SUBSPACE + 5)
        self.assertEqual(sa.extend(0xFFFFFFFD), SUBSPACE - 3)

    def test_out_of_range(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            (lambda: SecurityAssociation(spi=1, seq=SUBSPACE),
             f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits'),
            (lambda: SecurityAssociation(spi=1, esn=True, seq=1 << 64),
             f'ESP: invalid sequence number: {1 << 64} does not fit in 64 bits'),
            (lambda: SecurityAssociation(spi=1, seq=-1),
             'ESP: invalid sequence number: -1 does not fit in 32 bits'),
            (lambda: SecurityAssociation(spi=1, window=0),
             'ESP: invalid window: 0 packets is outside 1 to 2**31 (RFC 4303 Appendix A2)'),
            (lambda: SecurityAssociation(spi=1, window=0x80000001),
             f'ESP: invalid window: {0x80000001} packets is outside 1 to 2**31 '
             f'(RFC 4303 Appendix A2)'),
            (lambda: self.association().extend(SUBSPACE),
             f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits'),
            (lambda: SecurityAssociation(spi=1).advance(SUBSPACE),
             f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits'),
        )
        for index, (call, message) in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(ProtocolError) as ctx:
                    call()
                self.assertEqual(str(ctx.exception), message)
        # an ESN SA starts anywhere in the 64-bit space
        self.assertEqual(self.association(0xFFFFFFFFFFFFFFFF).seq, 0xFFFFFFFFFFFFFFFF)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class IntegrityTests(unittest.TestCase):
    """The high-order bits in a separate integrity algorithm's ICV, parsed and built."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def context(self, **kwargs: 'Any') -> 'tuple[Any, Any]':
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext, SecurityAssociation

        sa = SecurityAssociation(spi=0x2963, integrity='HMAC_SHA2_256_128', integrity_key=HMAC_KEY,
                                 **kwargs)
        return sa, ContextRegistry.make(ESPContext(sa))

    def parse(self, packet: bytes, context: 'Any') -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import ESP

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return ESP(packet, len(packet), context=context)

    def test_the_icv_covers_the_high_order_bits(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        full = (3 << 32) | 5
        packet = null_hmac_packet(0x2963, full)
        sa, context = self.context(esn=True, seq=(3 << 32) | 1)
        info = self.parse(packet, context).info
        self.assertIs(info.status, ESPStatus.DECRYPTED)
        self.assertEqual((info.seq, info.esn, info.plaintext), (5, full, INNER_TCP))
        self.assertEqual(sa.seq, full)

        # without ESN, or with the high-order bits left out, the ICV does not verify
        _, plain = self.context()
        failed = self.parse(packet, plain).info
        self.assertIs(failed.status, ESPStatus.AUTH_FAILED)
        self.assertIsNone(failed.esn)
        sa, context = self.context(esn=True, seq=(3 << 32) | 1)
        failed = self.parse(null_hmac_packet(0x2963, full, esn=False), context).info
        self.assertIs(failed.status, ESPStatus.AUTH_FAILED)
        self.assertEqual(failed.error, f'ESP: integrity check value does not verify for SPI '
                                       f'0x00002963 sequence {full}')
        self.assertEqual(failed.esn, full)
        # an unauthentic packet leaves T where it was
        self.assertEqual(sa.seq, (3 << 32) | 1)

    def test_a_capture_across_a_subspace_boundary(self) -> None:
        """Every frame of one extraction decodes, through the wrap and back for a late one."""
        import pcapkit
        from pcapkit.protocols.internet.esp.protocol import (ESPContext, ESPStatus,
                                                             SecurityAssociation)

        fulls = (SUBSPACE - 2, SUBSPACE - 1, SUBSPACE, SUBSPACE + 1, SUBSPACE - 3, SUBSPACE + 2)
        path = pcap(self, [null_hmac_packet(0x2963, full) for full in fulls])
        sa = SecurityAssociation(spi=0x2963, integrity='HMAC_SHA2_256_128', integrity_key=HMAC_KEY,
                                 esn=True, seq=SUBSPACE - 4)
        extraction = pcapkit.extract(fin=path, context=ESPContext(sa))
        try:
            for frame, full in zip(extraction.frame, fulls):
                with self.subTest(full=full):
                    esp = frame.info.ethernet.ipv4.esp
                    self.assertIs(esp.status, ESPStatus.DECRYPTED)
                    self.assertEqual((esp.seq, esp.esn), (full % SUBSPACE, full))
                    self.assertEqual(str(frame.protochain), 'Ethernet:IPv4:ESP:IPv4:TCP')
            self.assertEqual(len(extraction.frame), len(fulls))
        finally:
            close_extractor(extraction)
        self.assertEqual(sa.seq, SUBSPACE + 2)

    def test_a_copied_registry_shares_the_state(self) -> None:
        """corekit.context: a registry copies its mapping, not the SA it holds."""
        from pcapkit.corekit.context import ContextRegistry

        sa, context = self.context(esn=True)
        self.parse(null_hmac_packet(0x2963, 9), ContextRegistry.make(context))
        self.assertEqual(sa.seq, 9)

    def test_round_trip(self) -> None:
        """make -> parse -> rebuild, byte for byte, with the ESN carried by the data."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        full = (7 << 32) | 9
        packet = null_hmac_packet(0x2963, full)
        # a fresh SA would infer subspace 0: a construction takes the number it was given
        sa, context = self.context(esn=True)
        built = ESP.from_fields(spi=0x2963, seq=full % SUBSPACE, esn=full, next=TransType.IPv4,
                                encrypt=True, payload=INNER_TCP, context=context)
        self.assertEqual(bytes(built), packet)
        self.assertIs(built.info.status, ESPStatus.DECRYPTED)
        self.assertEqual(built.info.esn, full)
        self.assertEqual(sa.seq, full)

        parsed = self.parse(packet, context)
        self.assertEqual(parsed.info, built.info)
        rebuilt = ESP.from_data(parsed.info, context=context)
        self.assertEqual(bytes(rebuilt), packet)
        self.assertEqual(rebuilt.info, parsed.info)

        # without the keys, the packet still rebuilds byte for byte, and so does an outer
        # layer, whose payload rebuild passes no context
        bare = ESP.from_data(parsed.info)
        self.assertEqual(bytes(bare), packet)
        self.assertIs(bare.info.status, ESPStatus.NO_SA)
        self.assertIsNone(bare.info.esn)
        datagram = ipv4(packet)
        outer = IPv4(datagram, len(datagram), context=context)
        self.assertEqual(outer.info.esp.esn, full)
        self.assertEqual(bytes(IPv4.from_data(outer.info)), datagram)

        # a verbatim construction is processed under the number it is given too
        _, fresh = self.context(esn=True)
        verbatim = ESP.from_fields(spi=0x2963, seq=full % SUBSPACE, esn=full, payload=packet[8:],
                                   context=fresh)
        self.assertEqual(bytes(verbatim), packet)
        self.assertEqual(verbatim.info, parsed.info)

    def test_make_refuses_what_it_cannot_read_back(self) -> None:
        """``seq`` is the 32-bit field, never wrapped; the full number goes in ``esn``."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESP
        from pcapkit.utilities.exceptions import ProtocolError

        wide = f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits'
        other = ('ESP: invalid extended sequence number: the security association for SPI '
                 '0x00002963 does not use Extended Sequence Numbers')
        _, plain = self.context()
        _, esn = self.context(esn=True)
        contexts = {'none': ContextRegistry(), 'plain': plain, 'esn': esn}
        cases = (
            ('none', {'seq': SUBSPACE}, wide),
            ('plain', {'seq': SUBSPACE}, wide),
            ('esn', {'seq': SUBSPACE}, wide),
            ('esn', {'seq': SUBSPACE, 'encrypt': True}, wide),
            ('none', {'seq': -1}, 'ESP: invalid sequence number: -1 does not fit in 32 bits'),
            ('esn', {'seq': 4, 'esn': (1 << 32) | 5},
             f'ESP: invalid extended sequence number: {(1 << 32) | 5} does not extend sequence '
             f'number 4'),
            ('esn', {'esn': 1 << 64},
             f'ESP: invalid extended sequence number: {1 << 64} does not extend sequence number 0'),
            ('plain', {'seq': 5, 'esn': (1 << 32) | 5}, other),
            ('plain', {'seq': 5, 'esn': (1 << 32) | 5, 'encrypt': True}, other),
        )
        for name, fields, message in cases:
            with self.subTest(context=name, **fields):
                with self.assertRaises(ProtocolError) as ctx:
                    ESP.from_fields(spi=0x2963, next=TransType.IPv4, payload=INNER_TCP,
                                    context=contexts[name], **fields)
                self.assertEqual(str(ctx.exception), message)

        # without an SA an ESN changes no octet, so the verbatim mode rebuilds without keys
        self.assertEqual(bytes(ESP.from_fields(spi=1, seq=4, esn=(9 << 32) | 4)),
                         bytes([0, 0, 0, 1, 0, 0, 0, 4]))

    def test_the_association_refuses_a_wide_number(self) -> None:
        """compute_icv, decrypt and encrypt take 64 bits only under ESN, ENCR_NULL included."""
        from pcapkit.utilities.exceptions import ProtocolError

        sa, _ = self.context()
        calls = {'compute_icv': lambda: sa.compute_icv(1, SUBSPACE, b''),
                 'decrypt': lambda: sa.decrypt(1, SUBSPACE, b'', b''),
                 'encrypt': lambda: sa.encrypt(1, SUBSPACE, b'')}
        wide = f'ESP: invalid sequence number: {SUBSPACE} does not fit in 32 bits'
        for name, call in calls.items():
            with self.subTest(method=name):
                with self.assertRaises(ProtocolError) as ctx:
                    call()
                self.assertEqual(str(ctx.exception), wide)
        sa, _ = self.context(esn=True)
        self.assertEqual(sa.encrypt(1, SUBSPACE, b'ab'), (b'ab', b''))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
@unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
class KnownAnswerTests(unittest.TestCase):
    """The combined mode suites' associated data, and CMAC's ICV, under ESN."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def context(self, *associations: 'Any') -> 'Any':
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext

        return ContextRegistry.make(ESPContext(*associations))

    def parse(self, packet: bytes, context: 'Any') -> 'Any':
        from pcapkit.protocols.internet.esp.protocol import ESP

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return ESP(packet, len(packet), context=context)

    def test_aes_gcm_mcgrew_esn_packets(self) -> None:
        """draft-mcgrew-gcm-test-01: the associated data is the SPI and all 64 bits."""
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation

        for key, nonce, full, plaintext, packet in GCM_ESN_VECTORS:
            with self.subTest(seq=f'{full:016x}', length=len(packet) // 2):
                keymat, iv = hx(key) + hx(nonce)[:4], hx(nonce)[4:]
                packet_, plaintext_ = hx(packet), hx(plaintext)
                spi = struct.unpack('!I', packet_[:4])[0]
                sa = SecurityAssociation(spi=spi, encryption='AES_GCM_16', encryption_key=keymat,
                                         esn=True, seq=full)
                context = self.context(sa)

                info = self.parse(packet_, context).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual(info.esn, full)
                self.assertEqual(info.plaintext + info.padding + bytes([info.pad_len, info.next]),
                                 plaintext_)

                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    built = ESP.from_fields(spi=spi, seq=full % SUBSPACE, esn=full, next=info.next,
                                            encrypt=True, iv=iv, pad_len=info.pad_len,
                                            payload=info.plaintext, context=context)
                    rebuilt = ESP.from_data(info, context=context)
                self.assertEqual(bytes(built), packet_)
                self.assertEqual(bytes(rebuilt), packet_)
                self.assertEqual(rebuilt.info, info)

                # the 8-octet associated data of a 32-bit SA does not authenticate it
                plain = SecurityAssociation(spi=spi, encryption='AES_GCM_16', encryption_key=keymat)
                self.assertIs(self.parse(packet_, self.context(plain)).info.status,
                              ESPStatus.AUTH_FAILED)

    def test_inference_reaches_the_mcgrew_packet(self) -> None:
        """From the last number of subspace 0x87654320, Seql 0 is the next subspace."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus, SecurityAssociation

        key, nonce, full, _, packet = GCM_ESN_VECTORS[0]
        sa = SecurityAssociation(spi=0x4321, encryption='AES_GCM_16',
                                 encryption_key=hx(key) + hx(nonce)[:4], esn=True, seq=full - 1)
        info = self.parse(hx(packet), self.context(sa)).info
        self.assertIs(info.status, ESPStatus.DECRYPTED)
        self.assertEqual((info.seq, info.esn, sa.seq), (0, full, full))

    def test_combined_mode_framing(self) -> None:
        """RFC 4309 s5, RFC 7634 s2.1 and RFC 4543 s3.3, recomputed with cryptography."""
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation

        spi, full, iv = 0x2963, (0x0102 << 32) | 0x0304, bytes(range(8))
        header, high = struct.pack('!II', spi, full % SUBSPACE), struct.pack('!I', full // SUBSPACE)
        aad = header[:4] + high + header[4:]
        trailer = INNER_TCP + bytes([1, 2, 2, 4])
        for name, key, salt in (('AES_CCM_16', bytes(16), bytes(3)),
                                ('CHACHA20_POLY1305', bytes(32), bytes(4)),
                                ('NULL_AUTH_AES_GMAC', bytes(16), bytes(4))):
            with self.subTest(name=name):
                if name == 'AES_CCM_16':
                    sealed = AESCCM(key, tag_length=16).encrypt(salt + iv, trailer, aad)
                elif name == 'CHACHA20_POLY1305':
                    sealed = ChaCha20Poly1305(key).encrypt(salt + iv, trailer, aad)
                else:
                    # GMAC authenticates the IV and the payload too, encrypting nothing
                    sealed = trailer + AESGCM(key).encrypt(salt + iv, b'', aad + iv + trailer)
                expected = header + iv + sealed

                sa = SecurityAssociation(spi=spi, encryption=name, encryption_key=key + salt,
                                         esn=True)
                context = self.context(sa)
                built = ESP.from_fields(spi=spi, seq=full % SUBSPACE, esn=full, next=TransType.IPv4,
                                        encrypt=True, iv=iv, payload=INNER_TCP, context=context)
                self.assertEqual(bytes(built), expected)
                info = self.parse(expected, context).info
                self.assertIs(info.status, ESPStatus.DECRYPTED)
                self.assertEqual((info.esn, info.plaintext), (full, INNER_TCP))

    def test_aes_cmac_icv(self) -> None:
        """AES-CTR under AES-CMAC-96: the CMAC runs over the high-order bits last."""
        from cryptography.hazmat.primitives import cmac
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPStatus, SecurityAssociation

        spi, full, iv = 0x2963, (5 << 32) | 6, bytes(8)
        key, nonce, ikey = bytes(16), bytes(4), bytes(range(16))
        # RFC 3686 s4: the counter block is the nonce, the IV, then a counter from one
        counter = nonce + iv + struct.pack('!I', 1)
        encryptor = Cipher(algorithms.AES(key), modes.CTR(counter)).encryptor()
        body = iv + encryptor.update(INNER_TCP + bytes([1, 2, 2, 4])) + encryptor.finalize()
        header = struct.pack('!II', spi, full % SUBSPACE)
        mac = cmac.CMAC(algorithms.AES(ikey))
        mac.update(header + body + struct.pack('!I', full // SUBSPACE))
        expected = header + body + mac.finalize()[:12]

        sa = SecurityAssociation(spi=spi, encryption='AES_CTR', encryption_key=key + nonce,
                                 integrity='AES_CMAC_96', integrity_key=ikey, esn=True)
        context = self.context(sa)
        built = ESP.from_fields(spi=spi, seq=full % SUBSPACE, esn=full, next=TransType.IPv4,
                                encrypt=True, iv=iv, payload=INNER_TCP, context=context)
        self.assertEqual(bytes(built), expected)
        self.assertIs(self.parse(expected, context).info.status, ESPStatus.DECRYPTED)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ImplicitIVTests(unittest.TestCase):
    """RFC 8750: the IV is the sequence number, and is never transmitted."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_suites(self) -> None:
        """s4: only the IV changes, so every other parameter is the base suite's."""
        from pcapkit.protocols.internet.esp.protocol import CIPHER_SUITES, CipherSuite

        for name, base in IIV_BASES:
            with self.subTest(name=name):
                suite, explicit = CipherSuite.get(name), CipherSuite.get(base)
                self.assertIs(suite, CipherSuite.get(name.replace('ENCR_', '')))
                self.assertEqual((suite.iv_length, suite.implicit_iv), (0, True))
                self.assertEqual((explicit.iv_length, explicit.implicit_iv), (8, False))
                for field in ('is_aead', 'block_size', 'icv_length', 'key_sizes', 'salt_length',
                              'requires_cryptography'):
                    self.assertEqual(getattr(suite, field), getattr(explicit, field), field)
        implicit = {suite.cipher.name for suite in CIPHER_SUITES.values() if suite.implicit_iv}
        self.assertEqual(implicit, {name for name, _ in IIV_BASES})

    @unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
    def test_nonce(self) -> None:
        """Figure 1 zero-extends a 32-bit number, and Figure 2 takes all 64 bits of an ESN."""
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import (ESP, ESPContext, ESPStatus,
                                                             SecurityAssociation)

        trailer = INNER_TCP + bytes([1, 2, 2, 4])
        primitives = {
            'ENCR_AES_CCM_8_IIV': (16, 3, lambda key: AESCCM(key, tag_length=8)),
            'ENCR_AES_GCM_16_IIV': (32, 4, AESGCM),
            'ENCR_CHACHA20_POLY1305_IIV': (32, 4, ChaCha20Poly1305),
        }
        for name, (length, salt_length, primitive) in primitives.items():
            for esn, full in ((False, 0x2963), (True, (0x2963 << 32) | 0x2958)):
                with self.subTest(name=name, esn=esn):
                    key, salt = bytes(range(length)), bytes(range(0xa0, 0xa0 + salt_length))
                    header = struct.pack('!II', 0x8750, full % SUBSPACE)
                    high = struct.pack('!I', full // SUBSPACE) if esn else b''
                    nonce = salt + (high or bytes(4)) + header[4:]
                    expected = header + primitive(key).encrypt(nonce, trailer,
                                                               header[:4] + high + header[4:])

                    sa = SecurityAssociation(spi=0x8750, encryption=name, encryption_key=key + salt,
                                             esn=esn)
                    context = ContextRegistry.make(ESPContext(sa))
                    built = ESP.from_fields(spi=0x8750, seq=full % SUBSPACE,
                                            esn=full if esn else None, next=TransType.IPv4,
                                            encrypt=True, payload=INNER_TCP, context=context)
                    self.assertEqual(bytes(built), expected)

                    parsed = ESP(expected, len(expected), context=context)
                    self.assertIs(parsed.info.status, ESPStatus.DECRYPTED)
                    self.assertEqual(parsed.info.plaintext, INNER_TCP)
                    # no IV on the wire: the payload data is the ciphertext alone
                    self.assertEqual(parsed.info.payload_data, expected[8:-sa.icv_length])
                    self.assertEqual(bytes(ESP.from_data(parsed.info, context=context)), expected)

                    wrong = SecurityAssociation(spi=0x8750, encryption=name,
                                                encryption_key=bytes(length) + salt, esn=esn)
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        failed = ESP(expected, len(expected),
                                     context=ContextRegistry.make(ESPContext(wrong))).info
                    self.assertIs(failed.status, ESPStatus.AUTH_FAILED)

    @unittest.skipUnless(HAS_CRYPTO, 'cryptography not installed, or its binding does not load')
    def test_an_explicit_iv_is_refused(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import SecurityAssociation
        from pcapkit.utilities.exceptions import ProtocolError

        sa = SecurityAssociation(spi=1, encryption='AES_GCM_16_IIV', encryption_key=bytes(20))
        self.assertEqual(sa.encrypt(1, 1, bytes(4), b''), sa.encrypt(1, 1, bytes(4)))
        with self.assertRaises(ProtocolError) as ctx:
            sa.encrypt(1, 1, bytes(4), bytes(8))
        self.assertEqual(str(ctx.exception), 'ESP: invalid IV: ENCR_AES_GCM_16_IIV takes its IV '
                                             'from the sequence number (RFC 8750 s4), got 8 octets')


if __name__ == '__main__':
    unittest.main()
