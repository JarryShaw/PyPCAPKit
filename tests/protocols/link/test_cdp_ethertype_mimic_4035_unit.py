# -*- coding: utf-8 -*-
"""EtherType 0x2000 reads as CDP where each engine reads it as CDP (#4035).

DPKT 1.9.8 maps ``ETH_TYPE_CDP``, 0x2000, in ``Ethernet._typesw``, which Ethernet II, its
802.1Q tags, ``LLC``'s SNAP PID, ``GRE``, ``SLL`` and ``SLL2`` read through, so under
``dpkt`` each reads as CDP. tshark 5.0.1 binds CDP to ``gre.proto`` and to no EtherType,
so under ``wireshark`` GRE's alone does; it reads SLL's and SLL2's as ``ethertype``
data. Scapy 2.8.0 binds ``CDPv2_HDR`` under SNAP's OUI 00-00-0C alone, so under
``scapy``, as unset, each stays Raw, ``CookedLinux`` and ``CookedLinuxV2`` among them. A
packet so read takes the verdicts of one SNAP carries (#4026), and every frame rebuilds
byte for byte.

"""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess  # nosec B404
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import VALUES, collect_protocol_warnings, mimic, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[3]

#: The issue's CDP packet: version 2, TTL 180 and a Device ID TLV.
CDP = bytes.fromhex('02b4 7ee9 0001 000b') + b'router1'

#: The layers before the payload of each of the issue's frames, and of an SLL and an SLL2 one.
BASE = {
    'Ethernet II': ['Ethernet'],
    '802.1Q': ['Ethernet', 'C_Tag'],
    'SNAP OUI 00-00-00': ['Ethernet', 'LLC', 'SNAP'],
    'GRE': ['Ethernet', 'IPv4', 'GRE'],
    'SLL': ['LinuxSLL1'],
    'SLL2': ['LinuxSLL2'],
}

#: The frames each engine reads as CDP, as measured.
READ_AS_CDP = {None: (), 'wireshark': ('GRE',), 'dpkt': tuple(BASE), 'scapy': ()}

#: Runs :func:`observe` in a fresh interpreter, on the tree at ``argv[1]``.
CHILD = ('import json, sys\n'
         'import pcapkit\n'
         'assert pcapkit.__file__.startswith(sys.argv[1]), pcapkit.__file__\n'
         'from tests.protocols.link.test_cdp_ethertype_mimic_4035_unit import observe\n'
         'print(json.dumps(observe()))\n')


def ipv4(total: 'int') -> 'bytes':
    """An IPv4 header of ``total`` octets in all, protocol GRE, its checksum computed."""
    header = bytearray(bytes.fromhex('4500') + total.to_bytes(2, 'big') + bytes.fromhex('00010000402f0000'
                                                                                         '0a000001' '0a000002'))
    checksum = sum(int.from_bytes(header[index:index + 2], 'big') for index in range(0, 20, 2))
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    header[10:12] = (~checksum & 0xFFFF).to_bytes(2, 'big')
    return bytes(header)


def frames(cdp: 'bytes') -> 'dict[str, bytes]':
    """The issue's four frames, and an SLL and an SLL2 one, each carrying ``cdp`` after an EtherType of 0x2000."""
    mac = bytes.fromhex('01000ccccccc' '001122334455')
    return {
        'Ethernet II': mac + b'\x20\x00' + cdp,
        '802.1Q': mac + bytes.fromhex('8100' '0001' '2000') + cdp,
        'SNAP OUI 00-00-00': mac + (8 + len(cdp)).to_bytes(2, 'big') + bytes.fromhex('aaaa03' '000000' '2000') + cdp,
        'GRE': mac + b'\x08\x00' + ipv4(24 + len(cdp)) + bytes.fromhex('0000' '2000') + cdp,
        # Received on an Ethernet interface (ARPHRD_ETHER), from a 6-octet address.
        'SLL': bytes.fromhex('0000' '0001' '0006' '001122334455' '0000' '2000') + cdp,
        'SLL2': bytes.fromhex('2000' '0000' '00000001' '0001' '00' '06' '001122334455' '0000') + cdp,
    }


def read(name: 'str', data: 'bytes') -> 'Any':
    """``data`` read as the frame ``name`` is: SLL's and SLL2's by their own class, any other as Ethernet."""
    from pcapkit.protocols.link.ethernet import Ethernet
    from pcapkit.protocols.link.linux_sll1 import LinuxSLL1
    from pcapkit.protocols.link.linux_sll2 import LinuxSLL2

    klass = {'SLL': LinuxSLL1, 'SLL2': LinuxSLL2}.get(name, Ethernet)
    return klass(io.BytesIO(data), len(data))


def chain(layer: 'Any') -> 'list[str]':
    """The class names of ``layer`` and each layer it carries."""
    names = []  # type: list[str]
    while type(layer).__name__ != 'NoPayload':
        names.append(type(layer).__name__)
        layer = layer.payload
    return names


def unrebuilt(layer: 'Any', data: 'bytes') -> 'list[str]':
    """The layers from ``layer`` down whose data model rebuilds other octets, or another model."""
    names, offset = [], 0  # type: list[str], int
    while type(layer).__name__ not in ('NoPayload', 'Raw'):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = type(layer).from_data(layer.info)
        if rebuilt.data != data[offset:] or rebuilt.info != layer.info:
            names.append(type(layer).__name__)
        offset += layer.length
        layer = layer.payload
    return names


def observe() -> 'dict[str, Any]':
    """Each frame read, its warnings, the layers that do not rebuild, and its rebuild read back."""
    seen = {}  # type: dict[str, Any]
    for name, data in frames(CDP).items():
        with collect_protocol_warnings() as caught:
            frame = read(name, data)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            built = type(frame).from_data(frame.info).data
        seen[name] = {'chain': chain(frame), 'warnings': caught, 'unrebuilt': unrebuilt(frame, data),
                      'built': built == data, 'read back': chain(read(name, built))}
    return seen


def expected(value: 'Optional[str]') -> 'dict[str, Any]':
    """What :func:`observe` gives under ``value``: CDP silently where the engine reads one, Raw elsewhere."""
    seen = {}  # type: dict[str, Any]
    for name, base in BASE.items():
        layers = base + ['CDP' if name in READ_AS_CDP[value] else 'Raw']
        seen[name] = {'chain': layers, 'warnings': [], 'unrebuilt': [], 'built': True, 'read back': layers}
    return seen


class EtherTypeCDPTests(unittest.TestCase):
    """EtherType 0x2000 at each of the issue's sites, under each value of ``PCAPKIT_MIMIC``."""

    def test_each_value_in_a_fresh_interpreter(self) -> 'None':
        """As set in the environment, which :mod:`pcapkit.utilities.config` reads once, at import."""
        for value in VALUES:
            env = {key: item for key, item in os.environ.items()
                   if key not in ('PCAPKIT_MIMIC', 'PCAPKIT_CHECKSUM_VERIFY')}
            env.update(PYTHONSAFEPATH='1', PYTHONPATH=str(ROOT))
            if value is not None:
                env['PCAPKIT_MIMIC'] = value
            with self.subTest(mimic=value):
                proc = subprocess.run([sys.executable, '-c', CHILD, str(ROOT)],  # nosec B603
                                      capture_output=True, text=True, env=env, timeout=scale_timeout(60), check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), expected(value))

    def test_a_packet_read_so_verifies_as_its_engine_builds_it(self) -> 'None':
        """Built under the engine, version 2 reads silently after each EtherType it reads as CDP, its checksum valid."""
        from pcapkit.corekit.checksum import ChecksumStatus
        from pcapkit.protocols.application.cdp import CDP as Protocol_CDP
        from pcapkit.utilities import config

        for value in ('wireshark', 'dpkt'):
            with mimic(value), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                cdp = bytes(Protocol_CDP.from_fields(version=2, ttl=180, tlvs=[(5, b'\x80')]))
                for name in READ_AS_CDP[value]:
                    data = frames(cdp)[name]
                    with self.subTest(mimic=value, frame=name), collect_protocol_warnings() as caught:
                        frame = read(name, data)
                        self.assertEqual(chain(frame), BASE[name] + ['CDP'])
                        self.assertIs(_last(frame).info.checksum_status, ChecksumStatus.VALID)
                        self.assertEqual(unrebuilt(frame, data), [])
                    self.assertEqual(caught, [])

    def test_an_empty_payload_or_a_stop_leaves_no_cdp_layer(self) -> 'None':
        """Under ``dpkt``, no payload is no layer and a stop at the carrier keeps it Raw; no length reads it all."""
        for name, stop in (('Ethernet II', 'Ethernet'), ('802.1Q', 'VLAN'), ('GRE', 'GRE'), ('SLL', 'LinuxSLL1')):
            data, carriers = frames(CDP)[name], BASE[name]
            with self.subTest(frame=name), mimic('dpkt'):
                empty = read(name, data[:-len(CDP)])
                self.assertEqual(chain(empty), carriers)
                self.assertEqual(unrebuilt(empty, data[:-len(CDP)]), [])

                stopped = type(read(name, data))(io.BytesIO(data), len(data), protocol=stop)
                self.assertEqual(chain(stopped), carriers + ['Raw'])
                self.assertEqual(bytes(_last(stopped).data), CDP)

                carrier = _carrier(read(name, data))
                cdp = carrier._import_next_layer(carrier.protocol)  # pylint: disable=protected-access
                self.assertEqual((type(cdp).__name__, bytes(cdp.data)), ('CDP', CDP))

    def test_snap_reads_on_a_pid_no_ethertype_names(self) -> 'None':
        """Under OUI 00-00-00, SNAP reads PID 0x2000 as the EtherType it is, where it was refused, and keeps it Raw."""
        from pcapkit.protocols.link.ethernet import Ethernet

        data = frames(CDP)['SNAP OUI 00-00-00']
        frame = Ethernet(io.BytesIO(data), len(data))
        self.assertEqual(chain(frame), ['Ethernet', 'LLC', 'SNAP', 'Raw'])
        self.assertEqual(frame.payload.payload.info.pid, 0x2000)
        self.assertEqual(unrebuilt(frame, data), [])

    def test_dpkt_keeps_a_vendor_pid_raw(self) -> 'None':
        """Under ``dpkt``, PID 0x2000 under a vendor OUI but Cisco's stays Raw, the departure SNAP's page records."""
        from pcapkit.protocols.link.ethernet import Ethernet

        for oui in ('0000f8', '123456'):
            data = frames(CDP)['SNAP OUI 00-00-00'].replace(bytes.fromhex('aaaa03000000'),
                                                           bytes.fromhex('aaaa03' + oui))
            with self.subTest(oui=oui), mimic('dpkt'):
                frame = Ethernet(io.BytesIO(data), len(data))
                self.assertEqual(chain(frame), ['Ethernet', 'LLC', 'SNAP', 'Raw'])
                self.assertEqual(unrebuilt(frame, data), [])


def _last(layer: 'Any') -> 'Any':
    """The innermost layer under ``layer``."""
    while type(layer.payload).__name__ != 'NoPayload':
        layer = layer.payload
    return layer


def _carrier(layer: 'Any') -> 'Any':
    """The layer under ``layer`` whose payload is its innermost."""
    while type(layer.payload.payload).__name__ != 'NoPayload':
        layer = layer.payload
    return layer


if __name__ == '__main__':
    unittest.main()
