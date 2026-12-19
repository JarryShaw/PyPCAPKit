# -*- coding: utf-8 -*-
"""The checksum declaration of :mod:`pcapkit.corekit.checksum.spec`.

GitHub issue #3945 (item 4) has a protocol class declare its checksum once, as
``__checksum__``, for :func:`verify_declared` and :func:`compute_declared` to read
on a parse and a construction under the two flags, in place of a hand-written
``CHECKSUM_VERIFY`` and ``CHECKSUM_COMPUTE`` block per protocol. These tests drive
both readers through a stand-in layer over an RSVP message, whose checksum RFC
2205 section 3.1.1 defines: the Internet checksum of the message to its RSVP
Length, all zeros meaning none was sent. The expected checksums come from a sum
written out here, not from :mod:`pcapkit.corekit.checksum.internet`; the
pseudo-headers, from
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`.
:file:`tests/corekit/test_checksum_spec_parity_3945_runtime.py` checks that
declarations of each family's shape give what the hand-written code gives.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import types
import unittest
import warnings
from unittest import mock

from pcapkit.corekit.checksum.internet import ChecksumStatus, compute_checksum, verify_checksum, verify_message
from pcapkit.corekit.checksum.spec import (INTERNET, MESSAGE, Algorithm, Checksum, Context, Cover, Offload,
                                           compute_declared, verify_declared)
from pcapkit.corekit.infoclass import Info
from pcapkit.protocols.application.rsvp.schema import RSVP as Schema_RSVP
from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo, pseudo_header
from pcapkit.utilities import config
from pcapkit.utilities.warnings import ChecksumWarning

#: RSVP's declaration, as RFC 2205 section 3.1.1 defines its checksum.
RSVP = Checksum(
    'checksum', absent=True,
    read=lambda layer, octets, schema, context: Cover(octets, {'length': max(schema.length, 8)}),
    make=lambda layer, octets, schema, context: Cover(octets[:max(schema.length, 8)]),
)

#: A declaration covering all the layer's octets, and with no absent value.
WHOLE = Checksum('checksum')

#: A declaration over a pseudo-header, which the readers take from the context.
PSEUDO = Checksum('checksum', pseudo=True)

#: The objects of a message: one TIME_VALUES object, its refresh period 30000.
BODY = bytes.fromhex('0008' '0501' '00007530')


def ones_complement(data: bytes) -> bytes:
    """RFC 1071's checksum of ``data``: the complement of its folded 16-bit sum."""
    data += b'\x00' * (len(data) % 2)
    total = sum(int.from_bytes(data[index:index + 2], 'big') for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total & 0xFFFF).to_bytes(2, 'big')


def header(body: bytes = BODY, *, checksum: bytes = b'\x00\x00', payload: bytes = b'') -> Schema_RSVP:
    """An RSVP header of a Path message carrying ``body``, its RSVP Length the message's."""
    return Schema_RSVP(vers_flags={'version': 1, 'flags': 0}, type=1, checksum=checksum, ttl=63,
                       reserved=0, length=8 + len(body), body=body, payload=payload)


def message(body: bytes = BODY, *, prefix: bytes = b'') -> bytes:
    """The octets of an RSVP message carrying ``body``, its checksum right over ``prefix`` and them."""
    octets = header(body).pack()
    return octets[:2] + ones_complement(prefix + octets) + octets[4:]


class Frame:
    """A header whose checksum field is not called ``checksum``: two octets, then its FCS."""

    def __init__(self, fcs: bytes = b'\x00\x00') -> None:
        self.fcs = fcs

    def pack(self) -> bytes:
        """The header's octets."""
        return b'\x12\x34' + self.fcs


class Layer:
    """What the readers read of a layer: its alias, octets, header and declaration."""

    alias = 'Demo'
    _checksum_pending = False

    def __init__(self, spec: Checksum, schema: 'Schema_RSVP | Frame', data: bytes = b'') -> None:
        self.__checksum__ = spec
        self.__header__ = schema
        self._data = data


#: Pseudo-headers of a message over IPv4 and IPv6, their reserved octets not zero, so that one made
#: anew for another length shows whether it keeps them.
V4 = IP_Pseudo.from_fields(src='192.0.2.1', dst='192.0.2.2', protocol=46, upper_length=16, zero=b'\x5a')
V6 = IP_Pseudo.from_fields(src='2001:db8::1', dst='2001:db8::2', protocol=46, upper_length=16,
                           zero=b'\x00\x5a\x00')

#: A pseudo-header, as the context carries one, its upper-layer length the message's.
PREFIX = types.SimpleNamespace(data=bytes.fromhex('c0000201' 'c0000202' '002e' '0010'),
                               info=types.SimpleNamespace(len=16))


def verify(data: bytes, spec: Checksum = RSVP, context: Context = Context()) -> Info:
    """The data model ``verify_declared`` leaves for ``data`` parsed under ``spec``."""
    info = Info.from_dict({'checksum': data[2:4]})
    with mock.patch.object(config, 'CHECKSUM_VERIFY', True):
        verify_declared(Layer(spec, header(checksum=data[2:4]), data), info, context)
    return info


class VerifyTests(unittest.TestCase):
    """:func:`verify_declared` records what the declared algorithm finds, under the flag alone."""

    def test_nothing_is_recorded_with_the_flag_off(self) -> None:
        info = Info.from_dict({})
        with mock.patch.object(config, 'CHECKSUM_VERIFY', False):
            verify_declared(Layer(RSVP, header(checksum=b'\x12\x34'), message()), info)
        self.assertNotIn('checksum_status', info)

    def test_each_outcome(self) -> None:
        good = message()
        with warnings.catch_warnings():
            warnings.simplefilter('error', ChecksumWarning)
            self.assertEqual(verify(good).checksum_status, ChecksumStatus.VALID)
            self.assertEqual(verify(good[:2] + bytes(2) + good[4:]).checksum_status, ChecksumStatus.NOT_COMPUTED)
            self.assertEqual(verify(good[:-1]).checksum_status, ChecksumStatus.TRUNCATED)
            bad = good[:2] + b'\x12\x34' + good[4:]
            with self.assertWarnsRegex(ChecksumWarning, rf'^Demo: checksum 0x1234 is wrong; 0x{good[2:4].hex()} '
                                                        r'expected$'):
                self.assertEqual(verify(bad).checksum_status, ChecksumStatus.INVALID)

    def test_the_hook_bounds_the_octets(self) -> None:
        # NOTE: Octets past the RSVP Length are another layer's, so they do not count;
        # with no hook, they do.
        data = message() + b'\xff\xee'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', ChecksumWarning)
            self.assertEqual(verify(data).checksum_status, ChecksumStatus.VALID)
            self.assertEqual(verify(data, WHOLE).checksum_status, ChecksumStatus.INVALID)
            self.assertEqual(verify(message(), WHOLE).checksum_status, ChecksumStatus.VALID)

    def test_a_status_the_hook_gives_is_recorded(self) -> None:
        spec = Checksum('checksum', Algorithm(verify=self.fail, compute=self.fail),
                        read=lambda layer, octets, schema, context: ChecksumStatus.NOT_COMPUTED)
        self.assertEqual(verify(message(), spec).checksum_status, ChecksumStatus.NOT_COMPUTED)

    def test_the_pseudo_header_comes_from_the_context(self) -> None:
        # NOTE: With none, nothing can be verified; the algorithm is not called.
        good = message(prefix=PREFIX.data)
        self.assertEqual(verify(good, PSEUDO, Context(pseudo=PREFIX)).checksum_status, ChecksumStatus.VALID)
        nothing = Checksum('checksum', Algorithm(verify=self.fail, compute=self.fail), pseudo=True)
        self.assertEqual(verify(good, nothing).checksum_status, ChecksumStatus.NO_PSEUDO_HEADER)

    def test_the_length_comes_from_the_pseudo_header(self) -> None:
        # NOTE: The IP layer's, so octets it counts and the capture lacks are a cut.
        longer = types.SimpleNamespace(data=PREFIX.data, info=types.SimpleNamespace(len=24))
        status = verify(message(prefix=PREFIX.data), PSEUDO, Context(pseudo=longer)).checksum_status
        self.assertEqual(status, ChecksumStatus.TRUNCATED)

    def test_a_hook_gives_options_over_the_pseudo_header(self) -> None:
        spec = Checksum('checksum', pseudo=True,
                        read=lambda layer, octets, schema, context: Cover(octets, {'prefix': b''}))
        self.assertEqual(verify(message(), spec, Context(pseudo=PREFIX)).checksum_status, ChecksumStatus.VALID)
        longer = Checksum('checksum', pseudo=True,
                          read=lambda layer, octets, schema, context: Cover(octets, {'length': 24,
                                                                                     'prefix': PREFIX.data}))
        good = message(prefix=PREFIX.data)
        self.assertEqual(verify(good, longer, Context(pseudo=PREFIX)).checksum_status, ChecksumStatus.TRUNCATED)
        with self.assertWarns(ChecksumWarning):
            status = verify(message(), PSEUDO, Context(pseudo=PREFIX)).checksum_status
        self.assertEqual(status, ChecksumStatus.INVALID)

    def test_a_hook_giving_a_length_gets_a_pseudo_header_carrying_it(self) -> None:
        # NOTE: As MH and HIP cover their header alone, the pseudo-header carrying its length.
        spec = Checksum('checksum', pseudo=True,
                        read=lambda layer, octets, schema, context: Cover(octets, {'length': 8}))
        good = message(b'', prefix=pseudo_header(V4, 8)) + BODY
        self.assertEqual(verify(good, spec, Context(pseudo=V4)).checksum_status, ChecksumStatus.VALID)

    def test_a_zero_is_absent_over_ipv4_alone(self) -> None:
        # NOTE: IPv6 makes the checksum mandatory (RFC 8200 section 8.1).
        spec = Checksum('checksum', pseudo=True, absent=True)
        zero = header().pack()
        self.assertEqual(verify(zero, spec, Context(pseudo=V4)).checksum_status, ChecksumStatus.NOT_COMPUTED)
        with self.assertWarns(ChecksumWarning):
            status = verify(zero, spec, Context(pseudo=V6)).checksum_status
        self.assertEqual(status, ChecksumStatus.INVALID)

    def test_what_offload_leaves(self) -> None:
        # NOTE: Unless the checksum is right; the pseudo-header's sum is its complement's complement.
        octets = header().pack()
        partial = (~int.from_bytes(ones_complement(V4.data), 'big') & 0xFFFF).to_bytes(2, 'big')
        spec = Checksum('checksum', pseudo=True, offload=(Offload.ZERO, Offload.PARTIAL))
        for field, status in ((b'\x00\x00', ChecksumStatus.NOT_COMPUTED), (partial, ChecksumStatus.NOT_COMPUTED),
                              (ones_complement(V4.data + octets), ChecksumStatus.VALID)):
            with self.subTest(field=field):
                data = octets[:2] + field + octets[4:]
                self.assertEqual(verify(data, spec, Context(pseudo=V4)).checksum_status, status)
        partial_only = Checksum('checksum', pseudo=True, offload=(Offload.PARTIAL,))
        with self.assertWarns(ChecksumWarning):
            status = verify(octets, partial_only, Context(pseudo=V4)).checksum_status
        self.assertEqual(status, ChecksumStatus.INVALID)

    def test_a_structure_inside_the_layer(self) -> None:
        # NOTE: As an option's or an extension's: its own declaration, octets and schema,
        # and the alias the hook names.
        spec = Checksum('fcs', read=lambda layer, octets, schema, context: Cover(octets, alias='Demo trailer'))
        info = Info.from_dict({})
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True), \
                self.assertWarnsRegex(ChecksumWarning, '^Demo trailer: checksum 0xabcd is wrong'):
            verify_declared(Layer(RSVP, header(), message()), info, spec=spec, octets=b'\x12\x34\xab\xcd',
                            schema=Frame(b'\xab\xcd'))
        self.assertEqual(info.checksum_status, ChecksumStatus.INVALID)


class ComputeTests(unittest.TestCase):
    """:func:`compute_declared` fills in a checksum left out, under the flag alone."""

    def compute(self, schema: Schema_RSVP, checksum: 'bytes | None' = None, spec: Checksum = RSVP,
                context: Context = Context(), *, flag: bool = True) -> bytes:
        """The octets of ``schema`` once ``compute_declared`` has read it."""
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', flag):
            compute_declared(Layer(spec, schema), schema, checksum, context)
        return schema.pack()

    def test_zeros_stay_with_the_flag_off(self) -> None:
        self.assertEqual(self.compute(header(), flag=False)[2:4], b'\x00\x00')

    def test_a_given_checksum_is_kept(self) -> None:
        self.assertEqual(self.compute(header(checksum=b'\x12\x34'), b'\x12\x34')[2:4], b'\x12\x34')

    def test_the_hook_bounds_the_octets(self) -> None:
        self.assertEqual(self.compute(header(payload=b'\xff\xee')), message() + b'\xff\xee')
        whole = header(payload=b'\xff\xee').pack()
        self.assertEqual(self.compute(header(payload=b'\xff\xee'), spec=WHOLE)[2:4], ones_complement(whole))

    def test_a_zero_sum_goes_as_ones(self) -> None:
        # NOTE: These octets sum to 0xffff, so their checksum is zero, which RSVP sends as
        # ones since zeros say none was sent; with no such option, zero is written.
        body = bytes.fromhex('b0f20000')
        self.assertEqual(ones_complement(header(body).pack()), b'\x00\x00')
        self.assertEqual(self.compute(header(body))[2:4], b'\xff\xff')
        self.assertEqual(self.compute(header(body), spec=WHOLE)[2:4], b'\x00\x00')

    def test_a_hook_gives_its_own_prefix(self) -> None:
        spec = Checksum('checksum', pseudo=True,
                        make=lambda layer, octets, schema, context: Cover(octets, {'prefix': b''}))
        field = self.compute(header(), spec=spec, context=Context(pseudo=V4))[2:4]
        self.assertEqual(field, ones_complement(header().pack()))

    def test_a_hook_covering_part_gets_a_pseudo_header_carrying_it(self) -> None:
        # NOTE: As MH and HIP cover their header alone, the pseudo-header carrying its length.
        spec = Checksum('checksum', pseudo=True, make=lambda layer, octets, schema, context: Cover(octets[:8]))
        field = self.compute(header(), spec=spec, context=Context(pseudo=V4))[2:4]
        self.assertEqual(field, ones_complement(pseudo_header(V4, 8) + header().pack()[:8]))

    def test_a_hook_computing_none_keeps_the_field(self) -> None:
        spec = Checksum('checksum', make=lambda layer, octets, schema, context: None)
        self.assertEqual(self.compute(header(), spec=spec)[2:4], b'\x00\x00')

    def test_a_pseudo_header_missing_leaves_it_pending(self) -> None:
        # NOTE: For the IP layer to compute (compute_upper); never when none is wanted.
        for checksum, context, flag, pending, field in (
            (None, Context(), True, True, b'\x00\x00'),
            (None, Context(pseudo=PREFIX), True, False, message(prefix=PREFIX.data)[2:4]),
            (None, Context(), False, False, b'\x00\x00'),
            (b'\x12\x34', Context(), True, False, b'\x12\x34'),
        ):
            with self.subTest(checksum=checksum, context=context, flag=flag):
                schema = header(checksum=checksum or b'\x00\x00')
                layer = Layer(PSEUDO, schema)
                layer._checksum_pending = not pending
                with mock.patch.object(config, 'CHECKSUM_COMPUTE', flag):
                    compute_declared(layer, schema, checksum, context)
                self.assertIs(layer._checksum_pending, pending)
                self.assertEqual(schema.checksum, field)


class ContextTests(unittest.TestCase):
    """:meth:`Context.prefix` makes the pseudo-header for a length as the IP layer's code does."""

    def test_a_pseudo_header_made_anew_keeps_its_reserved_octets(self) -> None:
        for pseudo in (V4, V6):
            with self.subTest(version=pseudo.version):
                self.assertEqual(Context(pseudo=pseudo).prefix(), pseudo.data)
                self.assertEqual(Context(pseudo=pseudo).prefix(8), pseudo_header(pseudo, 8))


class AlgorithmTests(unittest.TestCase):
    """The readers call the algorithm a declaration names, with what its hooks give."""

    def test_the_algorithms(self) -> None:
        self.assertIs(WHOLE.algorithm, INTERNET)
        self.assertEqual(INTERNET, (verify_checksum, compute_checksum))
        self.assertEqual(MESSAGE, (verify_message, compute_checksum))

    def test_the_declared_algorithm_is_called(self) -> None:
        calls = []  # type: list[tuple]
        algorithm = Algorithm(verify=lambda *args, **kwargs: calls.append(('verify', args, kwargs)) or 'status',
                              compute=lambda *args, **kwargs: calls.append(('compute', args, kwargs)) or b'\xab\xcd')
        def hook(layer: Layer, octets: bytes, schema: Schema_RSVP, context: Context) -> Cover:
            return Cover(octets[:10], {'option': context.length})

        spec = Checksum('checksum', algorithm, read=hook, make=hook)
        data = message() + b'\xff\xee'
        info = Info.from_dict({})
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True), mock.patch.object(config, 'CHECKSUM_COMPUTE', True):
            verify_declared(Layer(spec, header(checksum=b'\x12\x34'), data), info, Context(length=7))
            schema = header()
            compute_declared(Layer(spec, schema), schema, None, Context(length=9))
        self.assertEqual(info.checksum_status, 'status')
        self.assertEqual(schema.checksum, b'\xab\xcd')
        self.assertEqual(calls, [
            ('verify', ('Demo', data[:10], b'\x12\x34'), {'option': 7}),
            ('compute', (header().pack()[:10],), {'option': 9}),
        ])

    def test_the_declared_field_is_read_and_written(self) -> None:
        spec = Checksum('fcs')
        info = Info.from_dict({})
        frame = Frame(ones_complement(b'\x12\x34'))
        blank = Frame()
        with mock.patch.object(config, 'CHECKSUM_VERIFY', True), mock.patch.object(config, 'CHECKSUM_COMPUTE', True):
            verify_declared(Layer(spec, frame, frame.pack()), info)
            compute_declared(Layer(spec, blank), blank, None)
        self.assertEqual(info.checksum_status, ChecksumStatus.VALID)
        self.assertEqual(blank.fcs, ones_complement(b'\x12\x34'))


if __name__ == '__main__':
    unittest.main()
