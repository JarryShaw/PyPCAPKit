# -*- coding: utf-8 -*-
"""A declaration of each checksum shape gives what the hand-written code gives.

GitHub issue #3945 (item 4) moves the checksum sites onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`. This module declares one site
of each shape, here and nowhere else, and checks that
:func:`~pcapkit.corekit.checksum.spec.verify_declared` and
:func:`~pcapkit.corekit.checksum.spec.compute_declared` give the status, the
checksum warnings and the octets the hand-written code gives, under each
combination of the two flags, over the family's sample captures and copies of
them with the checksum corrupted, zeroed, as the pseudo-header's sum alone where
there is one, and as the hand-written code computes it:

======= ========================================== =============================================
Shape   Hand-written site                          What the declaration carries
======= ========================================== =============================================
UDP     ``UDP._verify_pseudo_checksum``, ``make``  the pseudo-header by default, ``absent``
                                                   and ``offload``, and a make over the Length
                                                   field's octets, ``total_length`` and
                                                   ``trailer`` given
DCCP    ``DCCP._verify_pseudo_checksum``, ``make`` a coverage from the pseudo-header's length,
                                                   a status of its own past the end
TCP     ``TCP._verify_pseudo_checksum``, ``make``  the pseudo-header by default, ``offload``,
                                                   and no hooks
ICMPv6  ``ICMPv6._verify_pseudo_checksum``,        the pseudo-header by default, and nothing
        ``make``                                   else
ICMP    ``ICMPv4.read``, ``make``                  the fragment and the frame's cut
                                                   (``MESSAGE``), the length read, octets
                                                   rewritten, a status of its own on a cut
OSPF    ``OSPF._verify_checksum``, ``OSPFv2.make`` octets excised, and where exempt a status
                                                   of its own and no computation
CALIPSO ``HOPOPT``'s CALIPSO option                a structure inside the layer, a CRC-16
SCTP    ``SCTP.checksum_valid``, ``make``          a CRC32c written little-endian
======= ========================================== =============================================

Each site is wrapped, so the declaration is read where the hand-written code ran,
handed what it was handed. SCTP records no status and computes its checksum under
neither flag, which :issue:`3949` changes, so its status is checked against
``checksum_valid`` and its field under ``CHECKSUM_COMPUTE`` alone. No sample
capture carries OSPF, so its packets are the Hello packets scapy builds.

Fixture tier, hence ``*_runtime.py``: it reads generated captures and skips, rather
than fails, where they have not been made.

"""
from __future__ import annotations

import contextlib
import functools
import itertools
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

import pcapkit
import pcapkit.corekit.checksum
from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ospf.authentication import Authentication
from pcapkit.corekit.checksum.crc import calipso_checksum, verify_calipso
from pcapkit.corekit.checksum.internet import ChecksumStatus, partial_checksum
from pcapkit.corekit.checksum.spec import (MESSAGE, Algorithm, Checksum, Context, Cover, Offload,
                                           compute_declared, verify_declared)
from pcapkit.corekit.infoclass import Info
from pcapkit.protocols.application.ospf.protocol import OSPF
from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import pseudo_header
from pcapkit.protocols.transport.dccp.protocol import DCCP
from pcapkit.protocols.transport.sctp.protocol import SCTP
from pcapkit.protocols.transport.tcp.protocol import TCP
from pcapkit.protocols.transport.udp.protocol import UDP
from pcapkit.utilities import config
from pcapkit.utilities.contextvars import rebuilding
from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, stacklevel
from pcapkit.utilities.warnings import ChecksumWarning, hold_warnings, warn
from tests._tiers import SAMPLE_ROOT

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): parses the sample captures under each flag combination.
__tier__ = 'LATEST'

#: The checksum modules, which the protocols import on first use.
MODULES = tuple(module for name, module in sorted(sys.modules.items())
                if name == 'pcapkit.corekit.checksum' or name.startswith('pcapkit.corekit.checksum.'))


def udp_make(layer: Any, octets: bytes, schema: Any, context: Context) -> Cover:
    # NOTE: Over the octets the Length field gives, all but the trailer for a jumbogram's
    # zero (RFC 2675), the pseudo-header carrying that length even past the octets made.
    length = schema.len or len(octets) - len(schema.trailer)
    return Cover(octets[:length], {'prefix': context.prefix(length)})


def dccp_read(layer: Any, octets: bytes, schema: Any, context: Context) -> Cover | ChecksumStatus:
    length = context.pseudo.info.len
    coverage = layer._checksum_coverage(layer.info.cscov, layer.info.hdr_len, length)
    if coverage <= length:
        return Cover(octets, {'length': coverage, 'prefix': context.prefix()})
    if not rebuilding.get():
        warn(f'{layer.alias}: checksum coverage {layer.info.cscov} runs past the {length} octets of '
                      f'the packet', ChecksumWarning, stacklevel=stacklevel())
    return ChecksumStatus.INVALID


def dccp_make(layer: Any, octets: bytes, schema: Any, context: Context) -> Cover:
    ccval, cscov = schema.cscov['ccval'], schema.cscov['cscov']
    coverage = layer._checksum_coverage(cscov, schema.offset * 4, len(octets))
    if cscov and coverage >= len(octets):
        schema.cscov = {'ccval': ccval, 'cscov': 0}
        octets, coverage = schema.pack(), len(octets)
    return Cover(octets[:coverage], {'prefix': context.prefix(len(octets))})


def icmp_read(layer: Any, octets: bytes, schema: Any, context: Context) -> Cover | ChecksumStatus:
    if '__short_read__' in schema.__dict__:
        return ChecksumStatus.TRUNCATED
    return Cover(layer._checksum_octets(octets), {'length': context.length})


def ospf_read(layer: Any, octets: bytes, schema: Any, context: Context) -> Cover | ChecksumStatus:
    if schema.auth_type == Authentication.Cryptographic_authentication:
        return ChecksumStatus.NOT_COMPUTED
    end = max(schema.length, 24)
    return Cover(octets[:16] + octets[24:end], {'length': end - 8})


def ospf_make(layer: Any, octets: bytes, schema: Any, context: Context) -> Optional[Cover]:
    if schema.version != 2 or schema.auth_type == Authentication.Cryptographic_authentication:
        return None
    return Cover(octets[:16] + octets[24:max(schema.length, 24)])


def crc32c_verify(alias: str, data: bytes, field: bytes) -> ChecksumStatus:
    expected = SCTP.calculate_checksum(data)
    if field == expected:
        return ChecksumStatus.VALID
    if not rebuilding.get():
        warn(f'{alias}: checksum {field.hex()} is wrong; {expected.hex()} expected', ChecksumWarning,
                      stacklevel=stacklevel())
    return ChecksumStatus.INVALID


SPECS = {
    'UDP': Checksum('checksum', pseudo=True, absent=True, offload=(Offload.PARTIAL,), make=udp_make),
    'DCCP': Checksum('checksum', pseudo=True, read=dccp_read, make=dccp_make),
    'TCP': Checksum('checksum', pseudo=True, offload=(Offload.ZERO, Offload.PARTIAL)),
    'ICMPv6': Checksum('checksum', pseudo=True),
    'ICMP': Checksum('checksum', MESSAGE, read=icmp_read,
                     make=lambda layer, octets, schema, context: Cover(layer._checksum_octets(octets))),
    'OSPF': Checksum('checksum', read=ospf_read, make=ospf_make),
    'CALIPSO': Checksum('checksum', Algorithm(verify=lambda alias, data, field: verify_calipso(alias, data),
                                              compute=calipso_checksum)),
    # NOTE: Over the header schema, as checksum_valid reads it.
    'SCTP': Checksum('chksum', Algorithm(verify=crc32c_verify, compute=SCTP.calculate_checksum),
                     read=lambda layer, octets, schema, context: Cover(bytes(schema))),
}

#: The captures each shape is checked over, and its checksum's offset and size.
CAPTURES = {
    'UDP': (('ipv4.pcap', 'ipv6.pcap', 'ipv4-frag.pcap', 'in.pcap', 'test.pcap'), 6, 2),
    'DCCP': (('options-transport.pcap',), 6, 2),
    'TCP': (('tcp.pcap', 'test.pcap', 'in.pcap', 'options-tcp.pcap'), 16, 2),
    'ICMPv6': (('ipv6.pcap', 'in.pcap'), 2, 2),
    'ICMP': (('little_endian.pcap', 'big_endian.pcap', 'big_endian_nanosecond.pcap'), 2, 2),
    'OSPF': ((), 12, 2),
    'CALIPSO': (('options-ipv6.pcap',), 8, 2),
    'SCTP': (('sctp.pcap', 'options-transport.pcap'), 8, 4),
}

#: OSPFv2 Hello packets as scapy builds them, with null, simple and cryptographic authentication.
HELLO = bytes.fromhex('ffffff00000a020100000028c000020100000000c0000202')
OSPF_PACKETS = (
    bytes.fromhex('02010030c000020100000000b69400000000000000000000') + HELLO,
    bytes.fromhex('02010030c000020100000000b69300017365637265742121') + HELLO,
    bytes.fromhex('02010030c000020100000000000000020001100000000001') + HELLO + bytes(16),
)


#: Echo Requests over IPv4, as a fragment and cut short, which no sample capture carries.
ICMP_PACKETS = (
    bytes.fromhex('45000024000120004001d6d4c0000201c000020208005435123400016162636465666768'),
    bytes.fromhex('45000024000100004001f6d4c0000201c0000202080054351234'),
)


class Run:
    """What the wrapped sites record over one parse or construction."""

    def __init__(self) -> None:
        #: (shape, what the hand-written code gave, what the declaration gave)
        self.pairs = []  # type: list[tuple[str, Any, Any]]
        #: (shape, layer, octets the checksum covers, context) for each checksum read
        self.seen = []  # type: list[tuple[str, Any, bytes, Context]]


def caught(call: Callable[[], Any], prefix: Optional[str] = None) -> tuple[Any, list[str]]:
    """``call()``, and the checksum warnings it raised, those starting with ``prefix`` if given."""
    # NOTE: At once, not held until the trial parse around them is kept.
    with hold_warnings(False), warnings.catch_warnings(record=True) as records:
        warnings.simplefilter('always')
        result = call()
    return result, [str(item.message) for item in records if issubclass(item.category, ChecksumWarning)
                    and (prefix is None or str(item.message).startswith(prefix))]


def verifying(run: Run, shape: str, owner: type, name: str, context: Callable[..., Context],
              status: Callable[..., Any], octets: Callable[..., Optional[bytes]] = lambda *args: None,
              schema: Callable[..., Any] = lambda *args: None) -> Any:
    """Wrap ``owner.name`` to verify the declaration of ``shape`` after it, as it ran."""
    original = getattr(owner, name)

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        result, base = caught(lambda: original(self, *args, **kwargs), f'{self.alias}: ')
        info = Info.from_dict({})
        given = Context() if context is None else context(self, args, kwargs)
        # NOTE: A declaration raising is a difference to report, not a parse error for the
        # protocol to swallow.
        try:
            _, declared = caught(lambda: verify_declared(self, info, given, spec=SPECS[shape],
                                                         octets=octets(self, args, result),
                                                         schema=schema(self, args, result)))
            outcome = (info.get('checksum_status'), declared)  # type: tuple[Any, Any]
        except Exception as error:  # pylint: disable=broad-except
            outcome = (f'raised {error!r}', [])
        run.pairs.append((shape, (status(self, args, result), base), outcome))
        run.seen.append((shape, self, octets(self, args, result) or self._data, given))
        return result
    return mock.patch.object(owner, name, wrapper)


def making(run: Run, shape: str, owner: type, name: str, field: str = 'checksum') -> Any:
    """Wrap ``owner.name`` to compute the declaration of ``shape`` on a twin of what it built."""
    original = getattr(owner, name)

    @functools.wraps(original)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        built = original(self, *args, **kwargs)
        pending = self.__dict__.get('_checksum_pending')
        with mock.patch.object(config, 'CHECKSUM_COMPUTE', False):
            twin = original(self, *args, **kwargs)
        given = kwargs.get(field)
        if given is None:
            setattr(twin, SPECS[shape].field, bytes(len(getattr(twin, SPECS[shape].field))))
        try:
            compute_declared(self, twin, given, Context(pseudo=kwargs.get('pseudo')), spec=SPECS[shape])
            outcome = (twin.pack(), self.__dict__.get('_checksum_pending'))  # type: tuple[Any, Any]
        except Exception as error:  # pylint: disable=broad-except
            outcome = (f'raised {error!r}', None)
        run.pairs.append((shape, (built.pack(), pending), outcome))
        if pending is not None:
            self._checksum_pending = pending
        return built
    return mock.patch.object(owner, name, wrapper)


@contextlib.contextmanager
def wrapped(run: Run) -> Iterator[None]:
    """Every site of :data:`SPECS` wrapped, recording into ``run``."""
    def recorded(self: Any, args: tuple, result: Any) -> Any:
        return result.get('checksum_status')

    def valid(self: Any, args: tuple, result: Any) -> Any:
        if not config.CHECKSUM_VERIFY:
            return None
        return ChecksumStatus.VALID if self.checksum_valid else ChecksumStatus.INVALID

    def read_length(self: Any, args: tuple, kwargs: dict) -> Context:
        length = kwargs.get('length', args[0] if args else None)
        return Context(length=len(self) if length is None else length)

    # NOTE: The IP layer verifies a pseudo-header checksum only under the flag; with it
    # off, the layers are read where they are parsed, to find nothing recorded.
    pseudo = (lambda self, args, kwargs: Context(pseudo=args[0])) if config.CHECKSUM_VERIFY else None
    point = '_verify_pseudo_checksum' if config.CHECKSUM_VERIFY else 'read'
    sites = (
        verifying(run, 'UDP', UDP, point, pseudo, (lambda self, args, result: self.info.get('checksum_status'))
                  if config.CHECKSUM_VERIFY else recorded),
        verifying(run, 'DCCP', DCCP, point, pseudo, (lambda self, args, result: self.info.get('checksum_status'))
                  if config.CHECKSUM_VERIFY else recorded),
        verifying(run, 'TCP', TCP, point, pseudo, (lambda self, args, result: self.info.get('checksum_status'))
                  if config.CHECKSUM_VERIFY else recorded),
        verifying(run, 'ICMPv6', ICMPv6, point, pseudo,
                  (lambda self, args, result: self.info.get('checksum_status')) if config.CHECKSUM_VERIFY else recorded),
        verifying(run, 'ICMP', ICMPv4, 'read', read_length, recorded),
        verifying(run, 'OSPF', OSPF, '_verify_checksum', None,
                  lambda self, args, result: args[0].get('checksum_status')),
        verifying(run, 'CALIPSO', HOPOPT, '_read_opt_calipso', None, recorded,
                  octets=lambda self, args, result: bytes(args[0]), schema=lambda self, args, result: args[0]),
        verifying(run, 'SCTP', SCTP, 'read', None, valid),
        making(run, 'UDP', UDP, 'make'),
        making(run, 'DCCP', DCCP, 'make'),
        making(run, 'TCP', TCP, 'make'),
        making(run, 'ICMPv6', ICMPv6, 'make'),
        making(run, 'ICMP', ICMPv4, 'make'),
        making(run, 'OSPF', OSPFv2, 'make'),
        making(run, 'CALIPSO', HOPOPT, '_make_opt_calipso'),
        making(run, 'SCTP', SCTP, 'make', 'chksum'),
    )
    with contextlib.ExitStack() as stack:
        for site in sites:
            stack.enter_context(site)
        yield


def frames(shape: str) -> Iterator[tuple[type, bytes]]:
    """The frames of the captures ``shape`` is checked over, with the class each is parsed as."""
    if shape == 'OSPF':
        yield from ((OSPF, packet) for packet in OSPF_PACKETS)
        return
    if shape == 'ICMP':
        yield from ((IPv4, packet) for packet in ICMP_PACKETS)
    for name in CAPTURES[shape][0]:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extraction = pcapkit.extract(fin=str(SAMPLE_ROOT / name), store=True, engine='default', verbose=False)
        for frame in extraction.frame:
            yield type(frame.payload), frame.payload.data


def variants(shape: str, layer: Any, context: Context, data: bytes, octets: bytes) -> list[bytes]:
    """``data`` with the checksum of ``octets`` corrupted, zeroed, as the pseudo-header's sum, and recomputed."""
    _, offset, size = CAPTURES[shape]
    if data.count(octets) != 1 or len(octets) < offset + size:
        return []
    start = data.index(octets) + offset
    fields = [bytes(octet ^ 0x5A for octet in data[start:start + size]), bytes(size)]
    if context.pseudo is not None:
        # NOTE: What checksum offload leaves on the sending host.
        fields.append(partial_checksum(context.pseudo.data))
    with mock.patch.object(config, 'CHECKSUM_COMPUTE', True), warnings.catch_warnings(), \
            contextlib.suppress(ProtocolError, FieldValueError):
        warnings.simplefilter('ignore')
        if shape == 'CALIPSO':
            fields.append(calipso_checksum(octets))
        elif shape == 'SCTP':
            fields.append(SCTP.calculate_checksum(octets))
        else:
            extra = {'pseudo': context.pseudo} if SPECS[shape].pseudo else {}
            fields.append(layer.from_data(layer.info, checksum=None, **extra).data[offset:offset + size])
    return [data[:start] + field + data[start + size:] for field in fields if field != data[start:start + size]]


def parse(run: Run, klass: type, data: bytes) -> None:
    """Parse ``data`` as ``klass`` with the sites wrapped, quietly."""
    with wrapped(run), warnings.catch_warnings():
        warnings.simplefilter('ignore')
        klass(data)


def make(run: Run, shape: str, layer: Any, context: Context) -> None:
    """Construct ``layer`` again with its checksum left out, with the sites wrapped."""
    with wrapped(run), warnings.catch_warnings():
        warnings.simplefilter('ignore')
        with contextlib.suppress(ProtocolError, FieldValueError):
            if shape == 'CALIPSO':
                for _, option in layer.info.options.items(multi=True):
                    if option.type == Enum_Option.CALIPSO:
                        layer._make_opt_calipso(option.type, domain=option.domain, level=option.level,
                                                bitmap=option.get('cmpt_bitmap', ()), pad=option.pad, checksum=None)
            elif SPECS[shape].pseudo:
                # NOTE: Also handed a pseudo-header carrying another length, which make() makes anew.
                pseudo = context.pseudo
                other = pseudo and type(pseudo).from_fields(src=pseudo.src, dst=pseudo.dst, protocol=pseudo.protocol,
                                                            upper_length=pseudo.info.len + 1, zero=pseudo.info.zero)
                for given in (pseudo, other, None):
                    layer.from_data(layer.info, checksum=None, pseudo=given)
                if shape == 'UDP':
                    # NOTE: A Length past the octets made, a trailer outside it, and a jumbogram's zero.
                    for extra in ({'total_length': layer.info.len + 4}, {'trailer': b'\xde\xad'},
                                  {'total_length': 0, 'trailer': b'\xde\xad'}):
                        layer.from_data(layer.info, checksum=None, pseudo=pseudo, **extra)
            else:
                layer.from_data(layer.info, **{SPECS[shape].field: None})


class ParityTests(unittest.TestCase):
    """Each shape's declaration gives what its hand-written code gives."""

    def setUp(self) -> None:
        # NOTE: The module table is put back before each test, without these; the protocols get this
        # module's, so both sides share one ChecksumStatus and one fragment context variable.
        for module in MODULES:
            sys.modules[module.__name__] = module

    def check(self, shape: str) -> None:
        if CAPTURES[shape][0] and not all((SAMPLE_ROOT / name).exists() for name in CAPTURES[shape][0]):
            self.skipTest(f'the {shape} captures are not made')
        statuses = set()
        for verify, compute in itertools.product((False, True), repeat=2):
            with mock.patch.object(config, 'CHECKSUM_VERIFY', verify), \
                    mock.patch.object(config, 'CHECKSUM_COMPUTE', compute):
                run = Run()
                for klass, data in frames(shape):
                    clean = Run()
                    parse(clean, klass, data)
                    run.pairs += clean.pairs
                    for name, layer, octets, context in clean.seen:
                        if name == shape and context.pseudo is not None:
                            # NOTE: Context.prefix makes what pseudo_header makes, at the pseudo-header's
                            # own length and at another.
                            run.pairs += [(shape, (pseudo_header(context.pseudo, length), None),
                                           (context.prefix(length), None))
                                          for length in (context.pseudo.info.len, len(octets) + 1)]
                        if name == shape:
                            make(run, shape, layer, context)
                            for variant in variants(shape, layer, context, data, octets):
                                parse(run, klass, variant)
            pairs = [(base, declared) for name, base, declared in run.pairs if name == shape]
            with self.subTest(verify=verify, compute=compute):
                self.assertTrue(pairs, f'no {shape} checksum was read or made')
                for base, declared in pairs:
                    if shape == 'SCTP' and isinstance(base[0], bytes) and not compute:
                        # NOTE: SCTP computes its checksum under either flag, until #3949.
                        continue
                    if shape == 'SCTP' and not isinstance(base[0], bytes):
                        self.assertEqual(declared[0], base[0])
                        self.assertEqual(bool(declared[1]), declared[0] is ChecksumStatus.INVALID)
                        continue
                    self.assertEqual(declared, base)
                statuses.update(base[0] for base, _ in pairs if isinstance(base[0], ChecksumStatus))
        # NOTE: The copies corrupted are what make a checksum wrong; the declaration must see one.
        self.assertIn(ChecksumStatus.INVALID, statuses)

    def test_udp(self) -> None:
        self.check('UDP')

    def test_dccp(self) -> None:
        self.check('DCCP')

    def test_tcp(self) -> None:
        self.check('TCP')

    def test_icmpv6(self) -> None:
        self.check('ICMPv6')

    def test_icmp(self) -> None:
        self.check('ICMP')

    def test_ospf(self) -> None:
        self.check('OSPF')

    def test_calipso(self) -> None:
        self.check('CALIPSO')

    def test_sctp(self) -> None:
        self.check('SCTP')


if __name__ == '__main__':
    unittest.main()
