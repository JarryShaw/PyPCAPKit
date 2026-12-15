# -*- coding: utf-8 -*-
"""A feature whose optional extra is not installed warns with its install command (GitHub issue #3659).

:func:`pcapkit.utilities.warnings.warn_missing_extra` reports a
:class:`~pcapkit.utilities.warnings.MissingExtraWarning` once per process for each
extra, on the logger and the :mod:`warnings` channel. Each site is run with its
dependency missing: its loader's cache reset and the import refused, so the loader
itself finds it missing. The import is refused at :func:`__import__` rather than with
:data:`None` in :data:`sys.modules`, which :func:`unittest.mock.patch.dict` would
restore wholesale, dropping the modules a parse imports lazily. The sites are NGAP's
and SNMP's read and make and DHCPv6's Kerberos names (``asn1``), and ESP's algorithms, AH's ICV
and HIP's signatures (``crypto``). Each warns once with the command, and a second
use does not. A fresh interpreter, given no :option:`-W` or
:envvar:`PYTHONWARNINGS`, prints it, as Python's default filters show a
:exc:`RuntimeWarning`.

"""
from __future__ import annotations

import builtins
import contextlib
import ipaddress
import os
import struct
import subprocess
import sys
import textwrap
import threading
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import scale_timeout

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): the warning hooks and a lock, and the legs where an extra's
#: packages do not install or load.
__tier__ = 'ALL'

#: What the ``crypto`` and ``asn1`` sites give after their reason.
CRYPTO = '; pip install pypcapkit[crypto]'
ASN1 = '; pip install pypcapkit[asn1]'
#: The reason the ``cryptography`` sites give, after the algorithm.
NEEDS_CRYPTOGRAPHY = ' needs the optional "cryptography" dependency, which is not installed'

#: An ``NGSetupRequest`` in aligned PER, as in :file:`tests/protocols/application/test_ngap_unit.py`.
NGSETUP_REQUEST = bytes.fromhex(
    '00150036000004001b00080002f839100001020052400d0500706361706b69742d676e62'
    '0066000d00000000010002f839000000080015400140'
)
#: A DER Realm, ``EXAMPLE.COM`` (RFC 4120, section 5.2.1).
REALM = b'\x1b\x0bEXAMPLE.COM'
#: An SNMPv1 GetRequest-PDU of community ``public`` for sysDescr.0 (RFC 1157, section 4.1.2).
SNMP_GET = bytes.fromhex('3026' '020100' '0406' '7075626c6963' 'a019' '020101' '020100' '020100'
                         '300e' '300c' '0608' '2b06010201010100' '0500')

#: The Responder's and the Initiator's HITs, ORCHIDs whose OGA ID is 1.
HIT_R = ipaddress.IPv6Address('2001:21::2')
HIT_I = ipaddress.IPv6Address('2001:21::1')
#: HIP's HOST_ID, SEQ and HIP_SIGNATURE parameter types, and its RSA algorithm (RFC 7401 s5.2).
HOST_ID, SEQ, HIP_SIGNATURE, RSA = 705, 385, 61697, 5

#: The checkout under test, three directories up, given to the child interpreter as
#: ``PYTHONPATH`` so that it imports this tree rather than an installed copy.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
#: Seconds the child has to import :mod:`pcapkit` and finish: a hang guard, sized as
#: in :file:`tests/utilities/test_exceptions_excepthook.py` for GraalPy (#3246).
TIMEOUT = 120


def refused(*names: str) -> 'Any':
    """A patch of :func:`__import__` raising :exc:`ImportError` for ``names`` and their submodules."""
    real_import = builtins.__import__

    def refusing_import(name: str, *args: 'Any', **kwargs: 'Any') -> 'Any':
        if any(name == package or name.startswith(f'{package}.') for package in names):
            raise ImportError(f'No module named {name!r}')
        return real_import(name, *args, **kwargs)

    return mock.patch('builtins.__import__', refusing_import)


def tlv(code: int, value: bytes) -> bytes:
    """A HIP parameter of type ``code`` holding ``value``, padded to 8 octets."""
    record = struct.pack('!HH', code, len(value)) + value
    return record + bytes(-len(record) % 8)


def hip(ptype: int, sender: 'ipaddress.IPv6Address', *params: bytes) -> bytes:
    """A HIP version 2 packet from ``sender`` to HIT_I."""
    body = b''.join(params)
    return (bytes([59, (40 + len(body)) // 8 - 1, ptype, 2 << 4 | 1]) + b'\x5a\xa5' + b'\x00\x00'
            + sender.packed + HIT_I.packed + body)


def ipv4_checksum(header: bytes) -> int:
    """The Internet checksum of ``header`` (RFC 1071)."""
    total = sum(struct.unpack(f'!{len(header) // 2}H', header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_ah(spi: int, icv: bytes, body: bytes) -> bytes:
    """An IPv4 datagram carrying an Authentication Header of ``spi`` and ``icv``, then ``body``."""
    ah = struct.pack('!BBHII', 59, (12 + len(icv)) // 4 - 2, 0, spi, 7) + icv + body
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(ah), 0x3659, 0, 64, 51, 0,
                         bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
    return header[:10] + struct.pack('!H', ipv4_checksum(header)) + header[12:] + ah


class MissingExtraTestCase(unittest.TestCase):
    """Each test starts with no extra warned of yet."""

    def setUp(self) -> None:
        from pcapkit.utilities import warnings as warnings_module

        self.module = warnings_module
        patcher = mock.patch.object(warnings_module, '_MISSING_EXTRAS', set())
        patcher.start()
        self.addCleanup(patcher.stop)

    @contextlib.contextmanager
    def warned(self) -> 'Iterator[list[str]]':
        """Collect the :class:`MissingExtraWarning` messages the block reports."""
        messages = []  # type: list[str]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            yield messages
        messages.extend(str(item.message) for item in caught
                        if issubclass(item.category, self.module.MissingExtraWarning))

    def assertOnce(self, message: str, trigger: 'Any') -> None:  # pylint: disable=invalid-name
        """Check the first ``trigger()`` warns ``message`` and a second warns nothing."""
        for expected in ([message], []):
            with self.subTest(expected=expected):
                with self.warned() as messages:
                    trigger()
                self.assertEqual(messages, expected)


class HelperTests(MissingExtraTestCase):
    """:func:`warn_missing_extra` itself."""

    def test_the_category(self) -> None:
        category = self.module.MissingExtraWarning
        self.assertTrue(issubclass(category, self.module.BaseWarning))
        self.assertTrue(issubclass(category, RuntimeWarning))
        self.assertFalse(issubclass(category, ImportWarning))
        self.assertIn('MissingExtraWarning', self.module.__all__)
        self.assertIn('warn_missing_extra', self.module.__all__)

    def test_a_plain_interpreter_prints_it_once(self) -> None:
        """Python's default filters show it, with no ``-W`` or ``PYTHONWARNINGS``."""
        code = textwrap.dedent(f'''
            import pcapkit.utilities.warnings as module
            assert module.__file__.startswith({REPO_ROOT!r}), module.__file__
            module.warn_missing_extra('asn1', 'reason')
            module.warn_missing_extra('asn1', 'reason')
        ''')
        env = {key: value for key, value in os.environ.items() if key != 'PYTHONWARNINGS'}
        env.update(PCAPKIT_DEVMODE='0', PYTHONSAFEPATH='1', PYTHONPATH=REPO_ROOT)
        child = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True,
                               env=env, timeout=scale_timeout(TIMEOUT), check=False)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(child.stderr.count('MissingExtraWarning'), 1, child.stderr)
        self.assertEqual(child.stderr.count('pip install pypcapkit[asn1]'), 1, child.stderr)

    def test_once_per_extra(self) -> None:
        with self.warned() as messages:
            for extra in ('asn1', 'crypto', 'asn1', 'crypto'):
                self.module.warn_missing_extra(extra, f'{extra} reason')
        self.assertEqual(messages, ['asn1 reason; pip install pypcapkit[asn1]',
                                    'crypto reason; pip install pypcapkit[crypto]'])

    def test_logged_once(self) -> None:
        with self.assertLogs('pcapkit', 'WARNING') as logs, warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.module.warn_missing_extra('asn1', 'reason')
            self.module.warn_missing_extra('asn1', 'reason')
        self.assertEqual([record.getMessage() for record in logs.records],
                         ['reason; pip install pypcapkit[asn1]'])

    def test_one_raised_as_an_error_is_warned_again(self) -> None:
        """Under ``-W error`` the first use raises, and is not counted as warned of."""
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            with self.assertRaisesRegex(self.module.MissingExtraWarning,
                                        r'^reason; pip install pypcapkit\[asn1\]$'):
                self.module.warn_missing_extra('asn1', 'reason')
        with self.warned() as messages:
            self.module.warn_missing_extra('asn1', 'reason')
            self.module.warn_missing_extra('asn1', 'reason')
        self.assertEqual(messages, ['reason; pip install pypcapkit[asn1]'])

    def test_a_discarded_trial_parse_keeps_it(self) -> None:
        """It describes the environment, not the layer a trial parse drops."""
        with self.warned() as messages:
            with self.module.hold_warnings() as block:
                self.module.warn_missing_extra('asn1', 'reason')
                self.module.warn('held', self.module.ProtocolWarning)
                block.discard = True
        self.assertEqual(messages, ['reason; pip install pypcapkit[asn1]'])

    def test_threads_warn_once(self) -> None:
        barrier = threading.Barrier(8)

        def use() -> None:
            barrier.wait()
            self.module.warn_missing_extra('crypto', 'reason')

        with mock.patch.object(self.module, 'warn') as warn:
            threads = [threading.Thread(target=use) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        warn.assert_called_once_with('reason; pip install pypcapkit[crypto]',
                                     self.module.MissingExtraWarning)


class ASN1Tests(MissingExtraTestCase):
    """The ``asn1`` sites, without :mod:`pycrate_asn1dir`."""

    def setUp(self) -> None:
        super().setUp()
        from pcapkit.protocols.application.ap import protocol as ap_module
        from pcapkit.protocols.application.dhcpv6 import protocol as dhcpv6_module
        from pcapkit.protocols.application.snmp import protocol as snmp_module

        # NOTE: The AP family imports each member's module with importlib, which the
        # patched __import__ does not see, so its modules are refused in sys.modules (#3012).
        for patcher in (mock.patch.object(ap_module, '_PYCRATE', {}),
                        mock.patch.dict(sys.modules, {f'pycrate_asn1dir.{name}': None for name in ap_module.AP.id()}),
                        mock.patch.object(snmp_module, '_PYCRATE', NotImplemented),
                        mock.patch.object(dhcpv6_module, '_KERBEROS', NotImplemented),
                        refused('pycrate_asn1dir')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_ngap_read_degrades_to_raw(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        def trigger() -> None:
            self.assertIs(type(SCTP.analyze(60, NGSETUP_REQUEST)), Raw)

        self.assertOnce('decoding NGAP needs the optional "pycrate" dependency, which is not '
                        f'installed{ASN1}', trigger)

    def test_ngap_make_raises(self) -> None:
        from pcapkit.protocols.application.ngap.protocol import NGAP
        from pcapkit.utilities.exceptions import ProtocolError

        def trigger() -> None:
            with self.assertRaisesRegex(ProtocolError, r'pip install pypcapkit\[asn1\]$'):
                NGAP(procedure=21, message='NGSetupRequest', value={'protocolIEs': []})

        self.assertOnce('encoding NGAP needs the optional "pycrate" dependency, which is not '
                        f'installed{ASN1}', trigger)

    def test_snmp_read_degrades_to_raw(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        def trigger() -> None:
            self.assertIs(type(UDP.analyze((161, 1024), SNMP_GET)), Raw)

        self.assertOnce('decoding SNMP needs the optional "pycrate" dependency, which is not '
                        f'installed{ASN1}', trigger)

    def test_snmp_make_raises(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities.exceptions import ProtocolError

        def trigger() -> None:
            with self.assertRaisesRegex(ProtocolError, r'pip install pypcapkit\[asn1\]$'):
                SNMP(version=0, type=0)

        self.assertOnce('encoding SNMP needs the optional "pycrate" dependency, which is not '
                        f'installed{ASN1}', trigger)

    def test_dhcpv6_kerberos_keeps_the_octets(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        raw = bytes.fromhex('01' '00a1b2') + struct.pack('!HH', 76, len(REALM)) + REALM

        def trigger() -> None:
            self.assertEqual(DHCPv6(raw, len(raw)).info.options[0].data, REALM)

        self.assertOnce('DHCPv6\'s Kerberos names need the optional "pycrate" dependency, which '
                        f'is not installed{ASN1}', trigger)

    def test_one_warning_across_the_sites(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.protocols.transport.udp.protocol import UDP

        raw = bytes.fromhex('01' '00a1b2') + struct.pack('!HH', 76, len(REALM)) + REALM
        with self.warned() as messages:
            SCTP.analyze(60, NGSETUP_REQUEST)
            UDP.analyze((161, 1024), SNMP_GET)
            DHCPv6(raw, len(raw))
        self.assertEqual(len(messages), 1)


class CryptoTests(MissingExtraTestCase):
    """The ``crypto`` sites, without ``cryptography`` or ``gostcrypto``."""

    def setUp(self) -> None:
        super().setUp()
        from pcapkit.corekit import ipsec
        from pcapkit.protocols.internet.esp import protocol as esp_module
        from pcapkit.protocols.internet.hip import protocol as hip_module

        self.esp_module = esp_module
        for patcher in (mock.patch.object(esp_module, '_CRYPTO', NotImplemented),
                        mock.patch.object(esp_module, '_GOST', NotImplemented),
                        mock.patch.object(ipsec, '_CMAC', NotImplemented),
                        mock.patch.object(hip_module, '_CRYPTO', NotImplemented),
                        refused('cryptography', 'gostcrypto')):
            patcher.start()
            self.addCleanup(patcher.stop)

    def esp(self, spi: int, body: bytes, **association: 'Any') -> 'Any':
        """Parse ``body`` as ESP of ``spi`` under an SA of ``association``; give its status."""
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESP, ESPContext, SecurityAssociation

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            sa = SecurityAssociation(spi=spi, **association)
        packet = struct.pack('!II', spi, 1) + body
        return ESP(packet, len(packet), context=ContextRegistry.make(ESPContext(sa))).info.status

    def test_esp_cipher(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        def trigger() -> None:
            status = self.esp(0x3659, bytes(64), encryption='AES_CBC', encryption_key=bytes(16),
                              integrity='HMAC_SHA2_256_128', integrity_key=bytes(32))
            self.assertIs(status, ESPStatus.UNSUPPORTED)

        self.assertOnce(f"ESP's ENCR_AES_CBC{NEEDS_CRYPTOGRAPHY}{CRYPTO}", trigger)

    def test_esp_gostcrypto_cipher(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        def trigger() -> None:
            status = self.esp(0x3659, bytes(32), encryption='ENCR_KUZNYECHIK_MGM_KTREE',
                              encryption_key=bytes(44))
            self.assertIs(status, ESPStatus.UNSUPPORTED)

        self.assertOnce("ESP's ENCR_KUZNYECHIK_MGM_KTREE needs the optional \"gostcrypto\" "
                        f'dependency, which is not installed{CRYPTO}', trigger)

    def test_esp_integrity(self) -> None:
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        def trigger() -> None:
            status = self.esp(0x3659, b'payload' + bytes([1, 2, 2, 6]) + bytes(12),
                              integrity='AES_CMAC_96', integrity_key=bytes(16))
            self.assertIs(status, ESPStatus.UNSUPPORTED)

        self.assertOnce(f"ESP's AUTH_AES_CMAC_96{NEEDS_CRYPTOGRAPHY}{CRYPTO}", trigger)

    def test_esp_on_graalpy_is_no_missing_extra(self) -> None:
        """A ``gostcrypto`` GraalPy miscomputes with is installed, so nothing is missing."""
        from pcapkit.protocols.internet.esp.protocol import ESPStatus

        with mock.patch.object(self.esp_module, 'load_gostcrypto', return_value=(None, None, None)), \
                mock.patch.object(self.esp_module, '_streebog_miscomputes', return_value=True), \
                self.warned() as messages:
            status = self.esp(0x3659, bytes(32), encryption='ENCR_KUZNYECHIK_MGM_KTREE',
                              encryption_key=bytes(44))
        self.assertEqual((status, messages), (ESPStatus.UNSUPPORTED, []))

    def test_ah_icv(self) -> None:
        from pcapkit.protocols.internet.ah.protocol import AHAssociation, AHContext, AHStatus
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            sa = AHAssociation(0x3659, integrity='AES_CMAC_96', integrity_key=bytes(16))
        packet = ipv4_ah(0x3659, bytes(12), b'pcapkit-3659')

        def trigger() -> None:
            self.assertIs(IPv4(packet, context=AHContext(sa)).payload.info.status, AHStatus.UNSUPPORTED)

        self.assertOnce(f"AH's AUTH_AES_CMAC_96{NEEDS_CRYPTOGRAPHY}{CRYPTO}", trigger)

    def test_hip_signature(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import (HIP, HIPAuthStatus, HIPContext,
                                                             HIPIdentity)

        hi = b'\x01\x03' + bytes(64)
        r1 = HIP(hip(2, HIT_R, tlv(HOST_ID, struct.pack('!HHH', len(hi), 0, RSA) + hi)))
        identity = HIPIdentity(HIT_R, r1.info.parameters[Parameter.HOST_ID])
        update = hip(16, HIT_R, struct.pack('!HHI', SEQ, 4, 7),
                     tlv(HIP_SIGNATURE, struct.pack('!H', RSA) + bytes(128)))

        def trigger() -> None:
            param = HIP(update, context=HIPContext(identity)).info.parameters[Parameter.HIP_SIGNATURE]
            self.assertIs(param.signature_status, HIPAuthStatus.UNSUPPORTED)

        self.assertOnce(f'verifying HIP signatures{NEEDS_CRYPTOGRAPHY}{CRYPTO}', trigger)


if __name__ == '__main__':
    unittest.main()
