# -*- coding: utf-8 -*-
"""GitHub issue #4198: TLS's and DTLS's Mimic Mode verdicts read through ``engine_verdict``.

``SSL._conform`` reports each site through
:func:`pcapkit.utilities.conformance.report`, with the verdict ``SSL._mimic``
reads from the module's ``_SSL_MIMIC`` table: ``'refuse'`` under an engine the
site's ``refused_by`` names, ``'flag'`` under one its ``flagged_by`` names,
``'accept'`` under another, and none unset or under DPKT or Scapy for a DTLS
record. A value the RFC allows but Wireshark flags -- a DTLS cookie past 32 octets
outside DTLS 1.0, a ``CompressedCertificate`` of ``uncompressed_length`` 0, an
empty ``ACK`` -- is reported with ``refused=None``, so it reads silently but under
Wireshark, which warns of it and builds it. A parsed ``TrustedAuthority`` of an
``IdentifierType`` RFC 6066 does not define is refused structurally, keeping its
extension's octets, but under Wireshark, which accepts it; a construction of one reads
the same entry, and a rebuild of parsed data builds it. The tests set
:data:`pcapkit.utilities.contextvars.constructing` for each way a layer is built.

"""

import contextlib
import functools
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): a context variable, the warning hooks and records built in memory.
__tier__ = 'ALL'

#: The engines, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')
#: The ways a layer is built: a parse, a rebuild and a construction.
HOWS = (None, 'data', 'fields')
#: What a site Wireshark alone flags, of a value the RFC allows, does on a parse, a
#: rebuild and a construction, by engine.
ALLOWED = {
    None: ('silent', 'silent', 'silent'),
    'wireshark': ('warned', 'warned', 'warned'),
    'dpkt': ('silent', 'silent', 'silent'),
    'scapy': ('silent', 'silent', 'silent'),
}


def vec(data: bytes, size: int) -> bytes:
    """``data`` after its ``size``-octet length."""
    return len(data).to_bytes(size, 'big') + data


@contextlib.contextmanager
def built(how):  # type: ignore[no-untyped-def]
    """Read as a layer built ``how``, as :data:`constructing` records it."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)
    try:
        yield
    finally:
        constructing.reset(token)


def outcome(call, how):  # type: ignore[no-untyped-def]
    """``'raised'``, ``'warned'`` or ``'silent'``: what ``call`` does in a layer built ``how``."""
    from pcapkit.utilities.exceptions import ProtocolError

    try:
        with built(how), collect_protocol_warnings() as messages:
            call()
    except ProtocolError:
        return 'raised'
    return 'warned' if messages else 'silent'


def records():  # type: ignore[no-untyped-def]
    """A TLS 1.2 and a DTLS 1.2 ``alert`` record, parsed."""
    from pcapkit.protocols.application.dtls import DTLS
    from pcapkit.protocols.application.tls import TLS

    return (TLS(b'\x15\x03\x03' + vec(b'\x01\x00', 2)),
            DTLS(b'\x15\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + vec(b'\x01\x00', 2)))


class TableTests(unittest.TestCase):
    """``_SSL_MIMIC`` gives each engine's verdict from the site's engines and the record."""

    def test_each_engine(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import _SSL_MIMIC
        from pcapkit.utilities.conformance import engine_verdict

        for engine in ENGINES:
            for dtls in (False, True):
                read = engine is not None and not (dtls and engine in ('dpkt', 'scapy'))
                cases = {
                    ((), ()): 'accept' if read else None,
                    ((engine,), ()): 'refuse' if read else None,
                    ((), (engine,)): 'flag' if read else None,
                    (('other',), ('other',)): 'accept' if read else None,
                }
                for (refused_by, flagged_by), expected in cases.items():
                    with self.subTest(engine=engine, dtls=dtls, refused_by=refused_by, flagged_by=flagged_by), \
                            mimic(engine):
                        self.assertEqual(engine_verdict(_SSL_MIMIC, 'ssl', dtls, refused_by, flagged_by), expected)

    def test_mimic_reads_the_table(self) -> None:
        tls, dtls = records()
        for engine in ENGINES:
            for proto in (tls, dtls):
                read = engine is not None and not (proto is dtls and engine in ('dpkt', 'scapy'))
                with self.subTest(engine=engine, proto=proto.alias), mimic(engine):
                    self.assertEqual(proto._mimic((), (engine,)), 'flag' if read else None)
                    self.assertEqual(proto._mimic((engine,)) == 'refuse', read)


class ConformTests(unittest.TestCase):
    """``_conform`` reports through ``report`` as ``refused`` and the verdict say."""

    def test_refused(self) -> None:
        tls, _ = records()
        expected = {
            # (engine, refused_by, flagged_by): parse, rebuild, construction.
            (None, (), ()): ('warned', 'warned', 'raised'),
            ('wireshark', (), ()): ('silent', 'silent', 'silent'),
            ('wireshark', ('wireshark',), ()): ('raised', 'warned', 'raised'),
            ('wireshark', (), ('wireshark',)): ('warned', 'warned', 'raised'),
        }
        for (engine, refused_by, flagged_by), hows in expected.items():
            with self.subTest(engine=engine, refused_by=refused_by, flagged_by=flagged_by), mimic(engine):
                call = functools.partial(tls._conform, 'probe', refused_by=refused_by, flagged_by=flagged_by)
                self.assertEqual(tuple(outcome(call, how) for how in HOWS), hows)

    def test_odd_and_allowed(self) -> None:
        tls, _ = records()
        expected = {
            # (engine, refused): parse, rebuild, construction, flagged by Wireshark.
            (None, False): ('warned', 'warned', 'warned'),
            (None, None): ('silent', 'silent', 'silent'),
            ('wireshark', False): ('warned', 'warned', 'warned'),
            ('wireshark', None): ('warned', 'warned', 'warned'),
            ('dpkt', None): ('silent', 'silent', 'silent'),
        }
        for (engine, refused), hows in expected.items():
            with self.subTest(engine=engine, refused=refused), mimic(engine):
                call = functools.partial(tls._conform, 'probe', flagged_by=('wireshark',), refused=refused)
                self.assertEqual(tuple(outcome(call, how) for how in HOWS), hows)

    def test_peeking_reports_nothing(self) -> None:
        tls, _ = records()
        tls._peeking = True
        try:
            self.assertEqual(outcome(lambda: tls._conform('probe'), 'fields'), 'silent')
        finally:
            tls._peeking = False


class AllowedSiteTests(unittest.TestCase):
    """The values the RFC allows and Wireshark flags read silently under every other engine."""

    def check(self, call, expected=None):  # type: ignore[no-untyped-def]
        """``call`` does as ``expected`` says, by engine, :data:`ALLOWED` by default."""
        for engine, hows in (expected or ALLOWED).items():
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(tuple(outcome(call, how) for how in HOWS), hows)

    def test_hello_verify_request_cookie(self) -> None:
        _, dtls = records()
        for version in (0xFEFF, 0xFEFD):
            with self.subTest(version=version):
                self.check(functools.partial(dtls._read_hnd_hello_verify_request, 3,
                                             version.to_bytes(2, 'big') + vec(bytes(33), 1),
                                             dtls=True, version=version))

    def test_client_hello_cookie(self) -> None:
        _, dtls = records()

        def hello(version: int) -> bytes:
            return (version.to_bytes(2, 'big') + bytes(32) + vec(b'', 1) + vec(bytes(33), 1)
                    + vec(b'\x13\x01', 2) + vec(b'\x00', 1))

        self.check(lambda: dtls._read_hnd_client_hello(1, hello(0xFEFD), dtls=True, version=0xFEFD))
        # DTLS 1.0 bounds the cookie, so every engine but Wireshark, which flags it, reads it as unset.
        refused = dict.fromkeys(ENGINES, ('warned', 'warned', 'raised'))
        self.check(lambda: dtls._read_hnd_client_hello(1, hello(0xFEFF), dtls=True, version=0xFEFF), refused)

    def test_compressed_certificate_length(self) -> None:
        tls, _ = records()
        body = (1).to_bytes(2, 'big') + (0).to_bytes(3, 'big') + vec(b'\x01\x02', 3)
        self.check(lambda: tls._read_hnd_compressed_certificate(25, body, dtls=False, version=0x0304))

    def test_empty_ack(self) -> None:
        _, dtls = records()
        self.check(lambda: dtls._read_tls_ack(b'\x00\x00'))
        self.check(lambda: dtls._read_tls_ack(b'\x00\x10' + bytes(16)), dict.fromkeys(ENGINES, ('silent',) * 3))


class IdentifierTypeTests(unittest.TestCase):
    """A ``TrustedAuthority`` of an undefined ``IdentifierType`` is refused structurally but under Wireshark."""

    def test_each_engine(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import TrustedAuthorities
        from pcapkit.protocols.application.ssl.protocol import _SSL_MIMIC
        from pcapkit.utilities.conformance import engine_verdict

        wire = (3).to_bytes(2, 'big') + vec(vec(b'\x04', 2), 2)
        for proto in records():
            for engine in ENGINES:
                with mimic(engine):
                    self.assertEqual(engine_verdict(_SSL_MIMIC, 'identifier_type'),
                                     'accept' if engine == 'wireshark' else None)
                    for how in HOWS:
                        with self.subTest(proto=proto.alias, engine=engine, how=how), built(how), \
                                collect_protocol_warnings() as messages:
                            parsed, = proto._read_tls_extensions(wire, msg_type=HandshakeType.client_hello)
                        self.assertEqual(messages, [])
                        if engine == 'wireshark':
                            self.assertIsInstance(parsed.data, TrustedAuthorities)
                        else:
                            # NOTE: the refusal keeps the extension's octets.
                            self.assertEqual(parsed.data, vec(b'\x04', 2))

    def test_parse_and_construction_share_the_entry(self) -> None:
        from unittest import mock

        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl import protocol
        from pcapkit.protocols.application.ssl.data import TrustedAuthorities, TrustedAuthority
        from pcapkit.utilities.conformance import Rule, Rules
        from pcapkit.utilities.exceptions import ProtocolError

        wire = (3).to_bytes(2, 'big') + vec(vec(b'\x04', 2), 2)
        unknown = {'trusted_authorities_list': (TrustedAuthority(identifier_type=4, identifier=None),)}
        msg_type = HandshakeType.client_hello
        tls, _ = records()
        for accepted in ('wireshark', 'dpkt'):
            rules = Rules(*(rule for rule in protocol._SSL_MIMIC  # pylint: disable=protected-access
                            if rule.site != 'identifier_type'), Rule('identifier_type', accepted, 'accept'))
            with mock.patch.object(protocol, '_SSL_MIMIC', rules):
                for engine in ENGINES:
                    with self.subTest(accepted=accepted, engine=engine), mimic(engine):
                        parsed = tls._read_tls_extensions(wire, msg_type=msg_type)[0]
                        with built('fields'):
                            if engine == accepted:
                                self.assertIsInstance(parsed.data, TrustedAuthorities)
                                self.assertEqual(tls._make_tls_extensions([(3, unknown)], msg_type=msg_type), wire)
                            else:
                                self.assertEqual(parsed.data, vec(b'\x04', 2))
                                with self.assertRaisesRegex(ProtocolError, r'unknown identifier_type 4$'):
                                    tls._make_tls_extensions([(3, unknown)], msg_type=msg_type)
                        with built('data'):
                            # NOTE: a rebuild of parsed data builds it under every engine.
                            self.assertEqual(tls._make_tls_extensions([(3, unknown)], msg_type=msg_type), wire)


class StructuralSiteTests(unittest.TestCase):
    """A refusal by one engine leaves nothing to decode, so it is refused on every path."""

    def check(self, call, expected):  # type: ignore[no-untyped-def]
        for engine, hows in expected.items():
            with self.subTest(engine=engine), mimic(engine):
                self.assertEqual(tuple(outcome(call, how) for how in HOWS), hows)

    @staticmethod
    def layer(wire: bytes, suite: 'Optional[int]' = None):  # type: ignore[no-untyped-def]
        """A TLS record parsed, and a patch of the cipher suite it reads its key exchange by."""
        from unittest import mock

        from pcapkit.protocols.application.tls import TLS

        with collect_protocol_warnings():
            layer = TLS(wire, len(wire))
        return layer, mock.patch.object(TLS, '_cipher_suite', new_callable=mock.PropertyMock, return_value=suite)

    def test_server_key_exchange_params(self) -> None:
        from tests.protocols.application import test_tls_key_exchange_3653_unit as kx
        from tests.protocols.application._tls import record

        silent = ('silent',) * 3
        for name, body, loaded in (
                ('small dh_p', vec(b'p' * 4, 2) + vec(b'\x02', 2) + vec(kx.Y, 2) + kx.SIGNED, False),
                ('dh_g of 1', vec(kx.P, 2) + vec(b'\x00\x01', 2) + vec(kx.Y, 2) + kx.SIGNED, False),
                ('loaded', kx.DHP + kx.SIGNED, True)):
            layer, suite = self.layer(record(kx.SKE, body, kx.DHE_RSA), kx.DHE_RSA)
            with self.subTest(name), suite:
                read = functools.partial(layer._read_hnd_server_key_exchange, kx.SKE, body, dtls=False, version=0x0303)
                self.check(read, {**dict.fromkeys(ENGINES, silent), 'scapy': silent if loaded else ('raised',) * 3})

    def test_client_key_exchange_dh_yc(self) -> None:
        from tests.protocols.application import test_tls_key_exchange_3653_unit as kx
        from tests.protocols.application._tls import record

        silent = ('silent',) * 3
        for body, implicit in ((b'', True), (vec(kx.Y, 2), False)):
            layer, suite = self.layer(record(kx.CKE, body, kx.DH_RSA), kx.DH_RSA)
            with self.subTest(implicit=implicit), suite:
                read = functools.partial(layer._read_hnd_client_key_exchange, kx.CKE, body, dtls=False, version=0x0303)
                refused = ('raised',) * 3 if implicit else silent
                self.check(read, {**dict.fromkeys(ENGINES, silent), 'wireshark': refused})

    def test_certificate_url_padding(self) -> None:
        from tests.protocols.application import test_tls_handshake_bodies_2969_unit as hb

        for padding in (0, 2):
            body = b'\x00' + vec(hb.url_and_hash(b'http://x', padding), 2)
            layer, _ = self.layer(hb.record(False, hb.TLS12, hb.CURL, body))
            with self.subTest(padding=padding):
                # NOTE: unset, the padding breaks RFC 6066's rule, which _conform reports.
                read = functools.partial(layer._read_hnd_certificate_url, hb.CURL, body, dtls=False, version=0x0303)
                self.check(read, {
                    None: ('warned', 'warned', 'raised'), 'wireshark': ('silent',) * 3,
                    'dpkt': ('silent',) * 3, 'scapy': ('raised',) * 3,
                })


if __name__ == '__main__':
    unittest.main()
