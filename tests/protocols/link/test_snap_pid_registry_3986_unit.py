# -*- coding: utf-8 -*-
"""A payload under a vendor OUI dispatches through SNAP's PID registry. C.f. #3986.

:attr:`SNAP.__pid__ <pcapkit.protocols.link.snap.protocol.SNAP.__pid__>` maps an
OUI and a PID to the protocol class the payload is parsed as, and
:func:`~pcapkit.foundation.registry.protocols.link.register_snap_pid` writes it.
OUI ``00-00-00`` keeps reading its PID as an EtherType through
:attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>`, and a pair
with no entry stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. The
registry ships empty, so the cases bind a test-only protocol under Cisco's
``00-00-0C`` and ``0x2000``, where CDP is to bind (#3546).

"""

import unittest
import warnings
from unittest import mock

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An option-less IPv4 header of protocol 59 and no payload, 192.0.2.1 to 198.51.100.1.
IPV4 = bytes.fromhex('4500001400000000403b0000c0000201c6336401')

#: Cisco's OUI, and the PID CDP rides under it.
CISCO, CDP = 0x00000C, 0x2000


def snap_header(oui: 'int', pid: 'int') -> 'bytes':
    return oui.to_bytes(3, 'big') + pid.to_bytes(2, 'big')


class SNAPPIDRegistryTests(unittest.TestCase):
    """Each test puts back every registry it writes."""

    def setUp(self) -> None:
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.protocol import ProtocolBase

        for table in (SNAP.__pid__, Link.__proto__, ProtocolBase.__registry__):
            patch = mock.patch.dict(table)
            patch.start()
            self.addCleanup(patch.stop)

        class UnitVendor(Raw):
            """A test-only protocol, bound under a vendor OUI."""

        self.vendor = UnitVendor

    def _snap(self, data: 'bytes'):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.snap.protocol import SNAP

        return SNAP(data, len(data))

    def _register(self, code: 'int', protocol: 'object', oui: 'int') -> None:
        from pcapkit.foundation.registry import register_snap_pid

        register_snap_pid(code, protocol, oui=oui)  # type: ignore[arg-type]

    def test_the_registry_ships_empty_beside_link_s(self) -> None:
        """OUI ``00-00-00`` keeps Link's table and its EtherType ``register``."""
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.link.snap.protocol import SNAP

        self.assertIn('__pid__', vars(SNAP))
        self.assertEqual(dict(SNAP.__pid__), {})
        self.assertNotIn('__proto__', vars(SNAP))
        self.assertIs(SNAP.__proto__, Link.__proto__)
        self.assertIs(SNAP.register.__func__, Link.register.__func__)  # type: ignore[attr-defined]

    def test_a_registered_pid_dispatches_to_its_protocol(self) -> None:
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        self._register(CDP, self.vendor, CISCO)
        snap = self._snap(snap_header(CISCO, CDP) + IPV4)
        self.assertIs(type(snap.payload), self.vendor)
        self.assertEqual(bytes(snap.payload.data), IPV4)
        self.assertEqual(snap.payload.info.protocol, CDP)
        self.assertEqual((snap.info.oui, snap.info.pid), (CISCO, CDP))

        self._register(0x2001, ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'), CISCO)
        snap = self._snap(snap_header(CISCO, 0x2001) + IPV4)
        self.assertIs(type(snap.payload), IPv4)
        self.assertEqual(snap.protochain.chain, 'SNAP:IPv4')

    def test_a_registered_pid_with_nothing_to_parse_keeps_its_next_layer(self) -> None:
        """No octets past the header keep ``NoPayload``, and a parse stopped at SNAP keeps ``Raw``."""
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.misc.raw.protocol import Raw

        self._register(CDP, self.vendor, CISCO)
        self.assertIs(type(self._snap(snap_header(CISCO, CDP)).payload), NoPayload)

        raw = snap_header(CISCO, CDP) + IPV4
        for stop in ({'layer': 'Link'}, {'protocol': 'SNAP'}):
            with self.subTest(**stop):
                snap = SNAP(raw, len(raw), **stop)  # type: ignore[arg-type]
                self.assertIs(type(snap.payload), Raw)
                self.assertEqual(bytes(snap.payload.data), IPV4)

    def test_the_vendor_branch_measures_its_payload_without_a_length(self) -> None:
        """Called without a length, as its signature allows, it reads the whole payload."""
        self._register(CDP, self.vendor, CISCO)
        snap = self._snap(snap_header(CISCO, CDP) + IPV4)
        payload = snap._import_next_layer(-1)  # pylint: disable=protected-access
        self.assertIs(type(payload), self.vendor)
        self.assertEqual(bytes(payload.data), IPV4)

    def test_an_unregistered_pair_stays_raw(self) -> None:
        """The PID is keyed under its OUI: neither half alone finds the entry."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        self._register(CDP, self.vendor, CISCO)
        for oui, pid in ((CISCO, 0x2001), (0x00000D, CDP), (0x0000F8, 0x0800)):
            with self.subTest(oui=hex(oui), pid=hex(pid)):
                snap = self._snap(snap_header(oui, pid) + IPV4)
                self.assertIs(type(snap.payload), Raw)
                self.assertEqual(bytes(snap.payload.data), IPV4)

    def test_oui_zero_keeps_its_ethertype_dispatch(self) -> None:
        """Even with an entry keyed under OUI ``00-00-00``, which the registrar refuses."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.snap.protocol import SNAP

        self._register(0x0800, self.vendor, CISCO)
        SNAP.__pid__[(0, 0x0800)] = self.vendor
        snap = self._snap(snap_header(0, 0x0800) + IPV4)
        self.assertIs(type(snap.payload), IPv4)
        self.assertEqual(snap.protochain.chain, 'SNAP:IPv4')

    def test_frad_resolves_a_vendor_oui_as_snap_does(self) -> None:
        """FRAD reads its SNAP header inline, and reaches the registry with it."""
        from pcapkit.protocols.link.frad.protocol import FRAD
        from pcapkit.protocols.misc.raw.protocol import Raw

        self._register(CDP, self.vendor, CISCO)
        for oui, pid, kind in ((CISCO, CDP, self.vendor), (CISCO, 0x2001, Raw), (0x0080C2, CDP, Raw)):
            with self.subTest(oui=hex(oui), pid=hex(pid)):
                # DLCI 50 (RFC 2427 s3), UI control, the pad and NLPID 0x80, then SNAP.
                raw = bytes.fromhex('0c21' '03' '00' '80') + snap_header(oui, pid) + IPV4
                frad = FRAD(raw, len(raw))
                self.assertIs(type(frad.payload), kind)
                self.assertEqual(bytes(frad.payload.data), IPV4)
                self.assertEqual((frad.info.snap_oui, frad.info.snap_pid), (oui.to_bytes(3, 'big'), pid))
                self.assertEqual(FRAD.from_data(frad.info).data, raw)

        # The vendor layer records the PID it was dispatched on.
        raw = bytes.fromhex('0c21' '03' '00' '80') + snap_header(CISCO, CDP) + IPV4
        self.assertEqual(FRAD(raw, len(raw)).payload.info.protocol, CDP)

    def test_zero_and_the_top_are_accepted(self) -> None:
        from pcapkit.protocols.link.snap.protocol import SNAP

        for oui, pid in ((1, 0), (0xFFFFFF, 0xFFFF)):
            with self.subTest(oui=hex(oui), pid=hex(pid)):
                self._register(pid, self.vendor, oui)
                self.assertIs(SNAP.__pid__[(oui, pid)], self.vendor)

    def test_a_bad_argument_is_refused_and_writes_nothing(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.utilities.exceptions import RegistryError

        cases = (
            (True, self.vendor, CISCO, r'^SNAP: code must be an int'),
            (-1, self.vendor, CISCO, r'^SNAP: code must be an int from 0 to 65535, not -1$'),
            (0x10000, self.vendor, CISCO, r'^SNAP: code must be an int from 0 to 65535, not 65536$'),
            (2.0, self.vendor, CISCO, r'^SNAP: code must be an int'),
            (EtherType.Internet_Protocol_version_4, self.vendor, CISCO, r'^SNAP: code must be an int'),
            (CDP, self.vendor, True, r'^SNAP: oui must be an int, not True$'),
            (CDP, self.vendor, 2.0, r'^SNAP: oui must be an int, not 2\.0$'),
            (CDP, self.vendor, EtherType.Internet_Protocol_version_4,
             r'^SNAP: oui must be an int, not a member of EtherType: '),
            (CDP, self.vendor, -1, r'^SNAP: oui must be an int from 1 to 16777215, not -1$'),
            (CDP, self.vendor, 1 << 24, r'^SNAP: oui must be an int from 1 to 16777215, not 16777216$'),
            (CDP, self.vendor, 0, r'^SNAP: OUI 00-00-00 carries an EtherType'),
            (CDP, object, CISCO, r'^SNAP: protocol must be a Protocol subclass'),
        )
        pid, proto = dict(SNAP.__pid__), dict(Link.__proto__)
        for code, protocol, oui, pattern in cases:
            with self.subTest(code=code, protocol=protocol, oui=oui):
                with self.assertRaisesRegex(RegistryError, pattern):
                    self._register(code, protocol, oui)  # type: ignore[arg-type]
                self.assertEqual(dict(SNAP.__pid__), pid)
                self.assertEqual(dict(Link.__proto__), proto)

    def test_an_overwrite_warns_and_handing_back_the_entry_is_silent(self) -> None:
        from pcapkit.protocols.link.snap.protocol import SNAP
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.warnings import RegistryWarning

        self._register(CDP, self.vendor, CISCO)
        with self.assertWarnsRegex(RegistryWarning, r'^OUI 00-00-0C PID 0x2000 already registered, overwriting '):
            self._register(CDP, Raw, CISCO)
        self.assertIs(SNAP.__pid__[(CISCO, CDP)], Raw)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            self._register(CDP, Raw, CISCO)
        self.assertIs(SNAP.__pid__[(CISCO, CDP)], Raw)

        # Every octet of the OUI is printed in hex, not only a zero one.
        self._register(CDP, self.vendor, 0x0A0B0C)
        with self.assertWarnsRegex(RegistryWarning, r'^OUI 0A-0B-0C PID 0x2000 already registered, overwriting '):
            self._register(CDP, Raw, 0x0A0B0C)


if __name__ == '__main__':
    unittest.main()
