# -*- coding: utf-8 -*-
"""The bodies of IEEE 802.11 Management frames and the elements they carry (#2975).

:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` decodes the body of an
unprotected Management frame as IEEE Std 802.11-2020 section 9.3.3 lays it out, and
each element after its fixed fields as section 9.4.2 does: SSID, Supported Rates and
Extended Supported Rates, DSSS Parameter Set, TIM, Country, HT Capabilities, the
RSNE, HT Operation, VHT Capabilities, VHT Operation and Vendor Specific, and under
Element ID 255 the HE Capabilities and HE Operation elements of IEEE Std
802.11ax-2021 sections 9.4.2.248 and 9.4.2.249. An element of a Length its
specification refuses keeps its octets, as does one with no decoder. The FCS a
radiotap header's Flags field announces is read as ``fcs``, out of the elements, but
for a frame its PCAP record says the capture cut short, which keeps what it captured
of the FCS as ``trailer``; and the Element IDs carry the names the published standard
gives. Every frame is parsed, rebuilt from its parse and its ``to_dict()``, and built
back from fields. Every case builds its octets in memory.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python frame checks.
__tier__ = 'LATEST'

#: Management frame subtypes (IEEE Std 802.11-2020 Table 9-1).
ASSOC_REQ, ASSOC_RESP, REASSOC_REQ, REASSOC_RESP, PROBE_REQ, PROBE_RESP = 0, 1, 2, 3, 4, 5
TIMING_ADV, BEACON, ATIM, DISASSOC, AUTH, DEAUTH, ACTION = 6, 8, 9, 10, 11, 12, 13

#: Element IDs (IEEE Std 802.11-2020 Table 9-92) and Element ID Extensions.
SSID, RATES, DS, TIM, COUNTRY, HT_CAP, RSN, EXT_RATES = 0, 1, 3, 5, 7, 45, 48, 50
HT_OP, VHT_CAP, VHT_OP, VENDOR, EXTENSION = 61, 191, 192, 221, 255
HE_CAP, HE_OP = 35, 36

#: The flag bit of the second Frame Control octet that marks a frame protected.
PROTECTED = 0x40

#: The transmitter, and BSSID, of every frame here.
SA = bytes.fromhex('001122334455')

#: Cipher and AKM suite selectors of the IEEE 802.11 OUI (Tables 9-149 and 9-151).
CCMP, TKIP, BIP_CMAC = b'\x00\x0f\xac\x04', b'\x00\x0f\xac\x02', b'\x00\x0f\xac\x06'
PSK, SAE = b'\x00\x0f\xac\x02', b'\x00\x0f\xac\x08'

#: The radiotap header ``Radiotap()`` writes by default: no field.
RADIOTAP = bytes.fromhex('0000080000000000')

#: A radiotap header of a Flags field alone, its FCS-at-end bit 0x10 set.
RADIOTAP_FCS = bytes.fromhex('000009000200000010')

#: An FCS whose octets read as an SSID element of ``hi``, and its value, little-endian.
FCS, FCS_VALUE = b'\x00\x02hi', 0x69680200


def _mgmt(subtype: int, body: bytes, flags: int = 0) -> bytes:
    """A Management frame of ``subtype``: the 24-octet MAC header of section 9.3.3.1, then ``body``."""
    return bytes([subtype << 4, flags]) + bytes(2) + b'\xff' * 6 + SA + SA + b'\x10\x00' + body


def _elem(code: int, data: bytes) -> bytes:
    """An element: Element ID, Length, then ``data`` (section 9.4.2.1)."""
    return bytes([code, len(data)]) + data


def _ext(code: int, data: bytes) -> bytes:
    """An element of Element ID 255: its Element ID Extension, then ``data``."""
    return _elem(EXTENSION, bytes([code]) + data)


#: A Beacon's fixed fields: a Timestamp, a Beacon Interval of 100 TU and an ESS
#: with Privacy and Short Slot Time set (section 9.3.3.2).
BEACON_FIXED = bytes.fromhex('0807060504030201') + b'\x64\x00' + b'\x11\x04'


class _Base(unittest.TestCase):

    def _parse(self, raw: bytes) -> 'Any':
        """``raw`` parsed, after checking it rebuilds from its parse and its ``to_dict()``."""
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        parsed = IEEE802_11(raw, len(raw))
        self.assertEqual(parsed.data, raw)
        for data in (parsed.info, parsed.info.to_dict()):
            with self.subTest(rebuild=type(data).__name__):
                self.assertEqual(IEEE802_11.from_data(data).data.hex(), raw.hex())
        made = IEEE802_11.from_fields(**IEEE802_11._make_data(parsed.info))  # pylint: disable=protected-access
        self.assertEqual(made.data.hex(), raw.hex())
        return parsed

    def _element(self, raw: bytes) -> 'Any':
        """The one element of a Probe Request carrying ``raw`` alone."""
        parsed = self._parse(_mgmt(PROBE_REQ, raw))
        self.assertEqual(len(parsed.info.body.elements), 1)
        self.assertEqual(bytes(parsed.payload.data), b'')
        return parsed.info.body.elements[0]

    def _make(self, **kwargs: 'Any') -> bytes:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        fields = {'type': 0, 'addr1': 'ff:ff:ff:ff:ff:ff', 'addr2': '00:11:22:33:44:55',
                  'addr3': '00:11:22:33:44:55', 'seq_ctrl': {'fragment_number': 0, 'sequence_number': 1}}
        return IEEE802_11.from_fields(**{**fields, **kwargs}).data


class BodyTests(_Base):
    """Each Management frame body of section 9.3.3 this layer decodes."""

    def test_beacon_fixed_fields_and_common_elements(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.protocols.link.ieee802_11.data import Beacon, SubbandTriplet

        body = (BEACON_FIXED + _elem(SSID, b'home') + _elem(RATES, bytes.fromhex('82848b960c121824'))
                + _elem(DS, b'\x06') + _elem(TIM, b'\x00\x01\x01\x02') + _elem(COUNTRY, b'US \x01\x0b\x1e'))
        for subtype in (BEACON, PROBE_RESP):
            with self.subTest(subtype=subtype):
                parsed = self._parse(_mgmt(subtype, body))
                info = parsed.info.body
                self.assertIsInstance(info, Beacon)
                self.assertEqual((info.timestamp, info.beacon_interval, info.capability),
                                 (0x0102030405060708, 100, 0x0411))
                self.assertEqual([element.id for element in info.elements],
                                 [ElementID.SSID, ElementID.Supported_Rates, ElementID.DS_Parameter_Set,
                                  ElementID.TIM, ElementID.Country])
                self.assertEqual([element.length for element in info.elements], [4, 8, 1, 4, 6])
                ssid, rates, ds, tim, country = (element.data for element in info.elements)
                self.assertEqual(ssid.ssid, b'home')
                # 1, 2, 5.5 and 11 Mb/s basic, then 6, 9, 12 and 18 Mb/s, in 500 kb/s units.
                self.assertEqual([(rate.basic, rate.value) for rate in rates.rates],
                                 [(True, 2), (True, 4), (True, 11), (True, 22),
                                  (False, 12), (False, 18), (False, 24), (False, 36)])
                self.assertEqual(ds.current_channel, 6)
                self.assertEqual((tim.dtim_count, tim.dtim_period, tim.traffic_indicator, tim.bitmap_offset,
                                  tim.partial_virtual_bitmap), (0, 1, True, 0, b'\x02'))
                self.assertEqual(country.country, b'US ')
                self.assertIsInstance(country.triplets[0], SubbandTriplet)
                self.assertEqual((country.triplets[0].first_channel, country.triplets[0].number_of_channels,
                                  country.triplets[0].max_tx_power, country.pad), (1, 11, 30, None))
                self.assertEqual(parsed.length, 24 + len(body))
                self.assertEqual(type(parsed.payload).__name__, 'NoPayload')

    def test_association_and_reassociation(self) -> None:
        from pcapkit.protocols.link.ieee802_11.data import (AssociationRequest, AssociationResponse,
                                                            ReassociationRequest)

        ssid = _elem(SSID, b'home')
        request = self._parse(_mgmt(ASSOC_REQ, b'\x11\x04\x0a\x00' + ssid)).info.body
        self.assertIsInstance(request, AssociationRequest)
        self.assertEqual((request.capability, request.listen_interval, request.elements[0].data.ssid),
                         (0x0411, 10, b'home'))

        for subtype in (ASSOC_RESP, REASSOC_RESP):
            with self.subTest(subtype=subtype):
                response = self._parse(_mgmt(subtype, b'\x11\x04\x00\x00\x01\xc0' + ssid)).info.body
                self.assertIsInstance(response, AssociationResponse)
                # The AID's two high bits are set as section 9.4.1.8 sends them.
                self.assertEqual((response.capability, response.status_code, response.aid), (0x0411, 0, 0xC001))

        current = bytes.fromhex('0011223344aa')
        reassociation = self._parse(_mgmt(REASSOC_REQ, b'\x11\x04\x0a\x00' + current + ssid)).info.body
        self.assertIsInstance(reassociation, ReassociationRequest)
        self.assertEqual((reassociation.listen_interval, reassociation.current_ap), (10, '00:11:22:33:44:aa'))

    def test_probe_request_is_elements_alone(self) -> None:
        from pcapkit.protocols.link.ieee802_11.data import ProbeRequest

        body = _elem(SSID, b'') + _elem(RATES, b'\x02\x04')
        parsed = self._parse(_mgmt(PROBE_REQ, body))
        self.assertIsInstance(parsed.info.body, ProbeRequest)
        self.assertEqual(parsed.info.body.elements[0].data.ssid, b'')
        self.assertEqual(parsed.length, 24 + len(body))

    def test_disassociation_and_deauthentication(self) -> None:
        from pcapkit.protocols.link.ieee802_11.data import Disassociation

        for subtype in (DISASSOC, DEAUTH):
            with self.subTest(subtype=subtype):
                body = self._parse(_mgmt(subtype, b'\x03\x00' + _elem(VENDOR, b'\x00\x50\xf2\x01'))).info.body
                self.assertIsInstance(body, Disassociation)
                self.assertEqual(body.reason_code, 3)
                self.assertEqual((body.elements[0].data.oui, body.elements[0].data.data), (b'\x00\x50\xf2', b'\x01'))

    def test_authentication_reads_elements_for_its_algorithms_only(self) -> None:
        # Open System, sequence 1, success, then an element; SAE (3) leads with a
        # Finite Cyclic Group field of its own (section 9.3.3.11), so its octets stay.
        open_system = self._parse(_mgmt(AUTH, b'\x00\x00\x01\x00\x00\x00' + _elem(VENDOR, b'\x00\x50\xf2')))
        body = open_system.info.body
        self.assertEqual((body.algorithm, body.sequence, body.status_code), (0, 1, 0))
        self.assertEqual(body.elements[0].data.oui, b'\x00\x50\xf2')

        group = b'\x13\x00' + bytes(32)
        sae = self._parse(_mgmt(AUTH, b'\x03\x00\x01\x00\x00\x00' + group))
        self.assertEqual((sae.info.body.algorithm, sae.info.body.elements), (3, None))
        self.assertEqual(sae.length, 30)
        self.assertEqual(bytes(sae.payload.data), group)

    def test_atim_body_is_null(self) -> None:
        from pcapkit.protocols.link.ieee802_11.data import ATIM as Data_ATIM

        parsed = self._parse(_mgmt(ATIM, b'\xde\xad\xbe\xef'))
        self.assertIsInstance(parsed.info.body, Data_ATIM)
        self.assertEqual(parsed.length, 24)
        self.assertEqual(bytes(parsed.payload.data), b'\xde\xad\xbe\xef')

    def test_a_body_with_no_decoder_or_too_short_stays_raw(self) -> None:
        cases = {
            'Action': _mgmt(ACTION, b'\x04\x00' + _elem(SSID, b'x')),
            'Timing Advertisement': _mgmt(TIMING_ADV, BEACON_FIXED),
            'Beacon short of its fixed fields': _mgmt(BEACON, BEACON_FIXED[:-1]),
            'Disassociation short of its Reason Code': _mgmt(DISASSOC, b'\x03'),
            'protected Beacon': _mgmt(BEACON, BEACON_FIXED + _elem(SSID, b'x'), PROTECTED),
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                parsed = self._parse(raw)
                self.assertNotIn('body', parsed.info)
                self.assertEqual(parsed.length, 24)
                self.assertEqual(type(parsed.payload).__name__, 'Raw')
                self.assertEqual(bytes(parsed.payload.data), raw[24:])

    def test_elements_are_read_while_one_fits(self) -> None:
        # A Supported Rates element claiming 5 octets with 1 there, and a lone
        # octet; an FCS of de ad be ef reads as Element ID 222 of 173 octets.
        for tail in (b'\x01\x05\x02', b'\x07', b'\xde\xad\xbe\xef'):
            with self.subTest(tail=tail.hex()):
                parsed = self._parse(_mgmt(PROBE_REQ, _elem(SSID, b'a') + tail))
                self.assertEqual(len(parsed.info.body.elements), 1)
                self.assertEqual(parsed.length, 27)
                self.assertEqual(bytes(parsed.payload.data), tail)

    def test_radiotap_hands_on_the_body(self) -> None:
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        raw = RADIOTAP + _mgmt(BEACON, BEACON_FIXED + _elem(SSID, b'home'))
        parsed = Radiotap(raw, len(raw))
        self.assertEqual(parsed.payload.info.body.elements[0].data.ssid, b'home')
        self.assertEqual(Radiotap.from_data(parsed.info).data, raw)

    def test_parsing_leaves_the_registries_as_they_were(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        before = [dict(registry) for registry in (IEEE802_11.__management__, IEEE802_11.__element__,
                                                  IEEE802_11.__extension__)]
        self._parse(_mgmt(ACTION, b''))
        self._parse(_mgmt(PROBE_REQ, _elem(114, b'mesh') + _ext(2, b'\x01')))
        self.assertEqual([dict(registry) for registry in (IEEE802_11.__management__, IEEE802_11.__element__,
                                                           IEEE802_11.__extension__)], before)


class ElementTests(_Base):
    """Each element of section 9.4.2 this layer decodes, at the Lengths it allows."""

    def test_rates_up_to_their_element_limits(self) -> None:
        self.assertEqual(len(self._element(_elem(RATES, bytes(range(1, 9)))).data.rates), 8)
        extended = self._element(_elem(EXT_RATES, bytes([0x80 | 48]) + bytes(range(1, 20)))).data.rates
        self.assertEqual((len(extended), extended[0].basic, extended[0].value), (20, True, 48))

    def test_country_triplets(self) -> None:
        from pcapkit.protocols.link.ieee802_11.data import OperatingTriplet, SubbandTriplet

        # Channels 1-13 at -10 dBm, then Operating Class 81 under Operating
        # Extension Identifier 201, and the Pad octet two triplets need.
        country = self._element(_elem(COUNTRY, b'DE\x04' + b'\x01\x0d\xf6' + b'\xc9\x51\x00' + b'\x00')).data
        subband, operating = country.triplets
        self.assertIsInstance(subband, SubbandTriplet)
        self.assertEqual((subband.first_channel, subband.number_of_channels, subband.max_tx_power), (1, 13, -10))
        self.assertIsInstance(operating, OperatingTriplet)
        self.assertEqual((operating.operating_extension_id, operating.operating_class, operating.coverage_class),
                         (201, 81, 0))
        self.assertEqual((country.country, country.pad), (b'DE\x04', 0))

    def test_ht_capabilities_and_operation(self) -> None:
        mcs = b'\xff\xff' + bytes(14)
        capabilities = self._element(_elem(HT_CAP, b'\x6e\x01\x17' + mcs + b'\x00\x00' + bytes(4) + b'\x00')).data
        self.assertEqual((capabilities.capability_information, capabilities.ampdu_parameters,
                          capabilities.supported_mcs_set, capabilities.extended_capabilities,
                          capabilities.txbf_capabilities, capabilities.asel_capabilities),
                         (0x016E, 0x17, mcs, 0, 0, 0))
        # Primary channel 36, secondary channel above, any channel width.
        operation = self._element(_elem(HT_OP, b'\x24\x05\x00\x00\x00\x00' + bytes(16))).data
        self.assertEqual((operation.primary_channel, operation.information, operation.basic_mcs_set),
                         (36, 0x05, bytes(16)))

    def test_rsne(self) -> None:
        # Version 1, CCMP group, CCMP and TKIP pairwise, PSK and SAE, MFPC and MFPR
        # (B6, B7), one PMKID and BIP-CMAC-128 (section 9.4.2.24.1).
        pmkid = bytes(range(16))
        data = (b'\x01\x00' + CCMP + b'\x02\x00' + CCMP + TKIP + b'\x02\x00' + PSK + SAE + b'\xc0\x00'
                + b'\x01\x00' + pmkid + BIP_CMAC)
        rsn = self._element(_elem(RSN, data)).data
        self.assertEqual(rsn.version, 1)
        self.assertEqual((rsn.group_data_cipher.oui, rsn.group_data_cipher.type), (b'\x00\x0f\xac', 4))
        self.assertEqual([suite.type for suite in rsn.pairwise_ciphers], [4, 2])
        self.assertEqual([suite.type for suite in rsn.akm_suites], [2, 8])
        self.assertEqual((rsn.rsn_capabilities, rsn.pmkids, rsn.group_management_cipher.type),
                         (0x00C0, (pmkid,), 6))

        # Every field after Version is optional, those after the last present absent.
        short = self._element(_elem(RSN, b'\x01\x00' + CCMP)).data
        self.assertEqual((short.group_data_cipher.type, short.pairwise_ciphers, short.akm_suites,
                          short.rsn_capabilities, short.pmkids, short.group_management_cipher),
                         (4, None, None, None, None, None))
        self.assertIsNone(self._element(_elem(RSN, b'\x01\x00')).data.group_data_cipher)

    def test_vht_capabilities_and_operation(self) -> None:
        capabilities = self._element(_elem(VHT_CAP, bytes.fromhex('b259820f' 'faff0000faff0000'))).data
        self.assertEqual((capabilities.information, capabilities.mcs_nss_set), (0x0F8259B2, 0x0000FFFA0000FFFA))
        # An 80 MHz channel centred on channel 42, basic VHT-MCS 0-7 for one stream.
        operation = self._element(_elem(VHT_OP, b'\x01\x2a\x00\xfc\xff')).data
        self.assertEqual((operation.channel_width, operation.ccfs0, operation.ccfs1, operation.basic_mcs_nss_set),
                         (1, 42, 0, 0xFFFC))

    def test_vendor_specific(self) -> None:
        # Microsoft's WMM Information element (OUI 00-50-F2, type 2).
        vendor = self._element(_elem(VENDOR, b'\x00\x50\xf2\x02\x00\x01\x00')).data
        self.assertEqual((vendor.oui, vendor.data), (b'\x00\x50\xf2', b'\x02\x00\x01\x00'))

    def test_he_capabilities(self) -> None:
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension

        # Channel Width Set B2 (160 MHz) and PPE Thresholds Present (B55), so
        # two HE-MCS maps and PPE Thresholds of NSTS 0 and RU Index Bitmask
        # 0011: 7 + 2 x 6 bits in 3 octets (802.11ax section 9.4.2.248.5).
        phy = bytes([0x08]) + bytes(5) + b'\x80' + bytes(4)
        mcs = b'\xfa\xff\xfa\xff' * 2
        element = self._element(_ext(HE_CAP, bytes.fromhex('010808000a00') + phy + mcs + b'\x18\x00\x00'))
        self.assertIs(element.extension, ElementIDExtension.HE_Capabilities)
        he = element.data
        self.assertEqual((he.mac_capabilities, he.phy_capabilities, he.mcs_nss_set, he.ppe_thresholds),
                         (0x000A00080801, int.from_bytes(phy, 'little'), mcs, b'\x18\x00\x00'))
        plain = self._element(_ext(HE_CAP, bytes(6) + bytes(11) + b'\xfa\xff\xfa\xff')).data
        self.assertEqual((plain.mcs_nss_set, plain.ppe_thresholds), (b'\xfa\xff\xfa\xff', None))

    def test_he_operation(self) -> None:
        # VHT Operation Information Present (B14), Co-Hosted BSS (B15) and 6 GHz
        # Operation Information Present (B17), each field present.
        data = b'\x00\xc0\x02' + b'\x05' + b'\xfc\xff' + b'\x01\x2a\x00' + b'\x03' + b'\x25\x02\x27\x00\x06'
        he = self._element(_ext(HE_OP, data)).data
        self.assertEqual((he.parameters, he.bss_color_information, he.basic_mcs_nss_set,
                          he.vht_operation_information, he.max_cohosted_bssid_indicator,
                          he.six_ghz_operation_information),
                         (0x02C000, 5, 0xFFFC, b'\x01\x2a\x00', 3, b'\x25\x02\x27\x00\x06'))
        bare = self._element(_ext(HE_OP, bytes(3) + b'\x01\xfc\xff')).data
        self.assertEqual((bare.vht_operation_information, bare.max_cohosted_bssid_indicator,
                          bare.six_ghz_operation_information), (None, None, None))

    def test_an_element_of_a_refused_length_keeps_its_octets(self) -> None:
        group = b'\x01\x00' + CCMP
        full = group + b'\x01\x00' + CCMP + b'\x01\x00' + PSK + bytes(4) + BIP_CMAC
        cases = (
            ('SSID of 33 octets', _elem(SSID, b'x' * 33), b'x' * 33),
            ('Supported Rates of none', _elem(RATES, b''), b''),
            ('Supported Rates of 9', _elem(RATES, bytes(9)), bytes(9)),
            ('Extended Supported Rates of none', _elem(EXT_RATES, b''), b''),
            ('DSSS Parameter Set of 2', _elem(DS, b'\x06\x07'), b'\x06\x07'),
            ('TIM of 3', _elem(TIM, b'\x00\x01\x00'), b'\x00\x01\x00'),
            ('TIM of 255', _elem(TIM, bytes(255)), bytes(255)),
            ('Country with no triplet', _elem(COUNTRY, b'US \x01\x0b'), b'US \x01\x0b'),
            ('Country of two triplets with no Pad', _elem(COUNTRY, b'US ' + bytes(6)), b'US ' + bytes(6)),
            ('Country of one triplet with a Pad', _elem(COUNTRY, b'US ' + bytes(4)), b'US ' + bytes(4)),
            ('HT Capabilities of 25', _elem(HT_CAP, bytes(25)), bytes(25)),
            ('RSNE of version 2', _elem(RSN, b'\x02\x00' + CCMP), b'\x02\x00' + CCMP),
            ('RSNE short of Version', _elem(RSN, b'\x01'), b'\x01'),
            ('RSNE ending in a suite', _elem(RSN, b'\x01\x00\x00\x0f'), b'\x01\x00\x00\x0f'),
            ('RSNE ending in a count', _elem(RSN, group + b'\x01'), group + b'\x01'),
            ('RSNE short of its suites', _elem(RSN, group + b'\x02\x00' + CCMP), group + b'\x02\x00' + CCMP),
            ('RSNE past its last field', _elem(RSN, full + b'\x00'), full + b'\x00'),
            ('HT Operation of 21', _elem(HT_OP, bytes(21)), bytes(21)),
            ('VHT Capabilities of 11', _elem(VHT_CAP, bytes(11)), bytes(11)),
            ('VHT Operation of 6', _elem(VHT_OP, bytes(6)), bytes(6)),
            ('Vendor Specific short of an OUI', _elem(VENDOR, b'\x00\x50'), b'\x00\x50'),
            ('HE Capabilities short of its fixed fields', _ext(HE_CAP, bytes(16)), bytes(16)),
            ('HE Capabilities short of a map', _ext(HE_CAP, bytes(20)), bytes(20)),
            ('HE Capabilities past its maps', _ext(HE_CAP, bytes(22)), bytes(22)),
            ('HE Capabilities short of its PPE Thresholds',
             _ext(HE_CAP, bytes(6) + b'\x00' * 6 + b'\x80' + bytes(4) + bytes(4) + b'\x18\x00'),
             bytes(6) + b'\x00' * 6 + b'\x80' + bytes(4) + bytes(4) + b'\x18\x00'),
            ('HE Operation short of its VHT Operation Information',
             _ext(HE_OP, b'\x00\x40\x00' + bytes(3)), b'\x00\x40\x00' + bytes(3)),
            ('HE Operation short of its fixed fields', _ext(HE_OP, bytes(5)), bytes(5)),
            ('HE Operation past its fields', _ext(HE_OP, bytes(7)), bytes(7)),
        )
        for name, raw, data in cases:
            with self.subTest(case=name):
                self.assertEqual(self._element(raw).data, data)

    def test_an_element_with_no_decoder_keeps_its_octets(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension

        cases = (
            (_elem(114, b'mesh'), ElementID.Mesh_ID, None, b'mesh'),
            (_elem(16, b'\x01\x02'), ElementID(16), None, b'\x01\x02'),
            (_ext(2, b'\x01'), ElementID.Element_ID_Extension_1, ElementIDExtension.FILS_Request_Parameters, b'\x01'),
            (_elem(EXTENSION, b''), ElementID.Element_ID_Extension_1, None, b''),
        )
        for raw, code, extension, data in cases:
            with self.subTest(raw=raw.hex()):
                element = self._element(raw)
                self.assertEqual((element.id, element.extension, element.data), (code, extension, data))
                self.assertEqual(element.length, raw[1])


class MakeTests(_Base):
    """``make()`` builds a body from its fields, an element from its fields or its octets."""

    def test_a_body_from_fields(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension
        from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype

        expected = _mgmt(BEACON, BEACON_FIXED + _elem(SSID, b'home') + _elem(RATES, b'\x82\x0c')
                         + _elem(RSN, b'\x01\x00' + CCMP + b'\x01\x00' + CCMP + b'\x01\x00' + PSK)
                         + _ext(HE_OP, bytes(3) + b'\x01\xfc\xff') + _elem(114, b'mesh'))
        # Members and their values alike name a subtype, an Element ID and an extension.
        for subtype, ssid, extension in ((ManagementSubtype.Beacon, ElementID.SSID, ElementIDExtension.HE_Operation),
                                         (BEACON, SSID, HE_OP)):
            with self.subTest(form=type(subtype).__name__):
                body = {'timestamp': 0x0102030405060708, 'beacon_interval': 100, 'capability': 0x0411,
                        'elements': [
                            {'id': ssid, 'data': {'ssid': b'home'}},
                            {'id': RATES, 'length': 2, 'data': {'rates': [{'basic': True, 'value': 2},
                                                                          {'basic': False, 'value': 12}]}},
                            {'id': RSN, 'data': {'version': 1, 'group_data_cipher': {'oui': b'\x00\x0f\xac',
                                                                                     'type': 4},
                                                 'pairwise_ciphers': [{'oui': b'\x00\x0f\xac', 'type': 4}],
                                                 'akm_suites': [{'oui': b'\x00\x0f\xac', 'type': 2}]}},
                            {'id': EXTENSION, 'extension': extension,
                             'data': {'bss_color_information': 1, 'basic_mcs_nss_set': 0xFFFC}},
                            {'id': 114, 'data': b'mesh'},
                        ]}
                self.assertEqual(self._make(subtype=subtype, body=body).hex(), expected.hex())
        self._parse(expected)

    def test_each_body_builds_as_it_parses(self) -> None:
        current = '00:11:22:33:44:aa'
        cases = (
            (ASSOC_REQ, {'capability': 0x0411, 'listen_interval': 10}, b'\x11\x04\x0a\x00'),
            (ASSOC_RESP, {'capability': 1, 'status_code': 2, 'aid': 3}, b'\x01\x00\x02\x00\x03\x00'),
            (REASSOC_REQ, {'listen_interval': 1, 'current_ap': current},
             b'\x00\x00\x01\x00' + bytes.fromhex('0011223344aa')),
            (PROBE_REQ, {}, b''),
            (PROBE_RESP, {'beacon_interval': 100}, bytes(8) + b'\x64\x00\x00\x00'),
            (ATIM, {}, b''),
            (DEAUTH, {'reason_code': 7}, b'\x07\x00'),
            (AUTH, {'algorithm': 1, 'sequence': 2, 'elements': [{'id': VENDOR, 'data': b'\x00\x50\xf2'}]},
             b'\x01\x00\x02\x00\x00\x00' + _elem(VENDOR, b'\x00\x50\xf2')),
            (AUTH, {'algorithm': 3, 'sequence': 1}, b'\x03\x00\x01\x00\x00\x00'),
        )
        for subtype, body, octets in cases:
            with self.subTest(subtype=subtype, body=body):
                raw = self._make(subtype=subtype, body=body)
                self.assertEqual(raw.hex(), _mgmt(subtype, octets).hex())
                self._parse(raw)

    def test_each_element_builds_as_it_parses(self) -> None:
        cases = (
            (DS, {'current_channel': 11}, b'\x0b'),
            (TIM, {'dtim_count': 1, 'dtim_period': 3, 'traffic_indicator': True, 'bitmap_offset': 2,
                   'partial_virtual_bitmap': b'\x00\x10'}, b'\x01\x03\x05\x00\x10'),
            (COUNTRY, {'country': b'DE\x04', 'triplets': [{'first_channel': 1, 'number_of_channels': 13,
                                                           'max_tx_power': -10},
                                                          {'operating_extension_id': 201, 'operating_class': 81}]},
             b'DE\x04\x01\x0d\xf6\xc9\x51\x00\x00'),
            (HT_CAP, {'capability_information': 0x016E}, b'\x6e\x01' + bytes(24)),
            (HT_OP, {'primary_channel': 36, 'information': 5}, b'\x24\x05' + bytes(20)),
            (VHT_CAP, {'information': 1, 'mcs_nss_set': 2}, b'\x01\x00\x00\x00\x02' + bytes(7)),
            (VHT_OP, {'channel_width': 1, 'ccfs0': 42}, b'\x01\x2a\x00\x00\x00'),
            (VENDOR, {'oui': b'\x00\x50\xf2', 'data': b'\x02'}, b'\x00\x50\xf2\x02'),
            (RSN, {}, b'\x01\x00'),
        )
        for code, data, octets in cases:
            with self.subTest(code=code):
                raw = self._make(subtype=PROBE_REQ, body={'elements': [{'id': code, 'data': data}]})
                self.assertEqual(raw.hex(), _mgmt(PROBE_REQ, _elem(code, octets)).hex())
                self._parse(raw)
        # No data is no fields: an empty SSID, the wildcard of section 9.4.2.2.
        self.assertEqual(self._make(subtype=PROBE_REQ, body={'elements': [{'id': SSID}]}),
                         _mgmt(PROBE_REQ, _elem(SSID, b'')))
        he = {'phy_capabilities': 0x08 | 1 << 55, 'ppe_thresholds': b'\x18\x00\x00'}
        raw = self._make(subtype=PROBE_REQ, body={'elements': [{'id': EXTENSION, 'extension': HE_CAP, 'data': he}]})
        phy = (0x08 | 1 << 55).to_bytes(11, 'little')
        self.assertEqual(raw.hex(), _mgmt(PROBE_REQ, _ext(HE_CAP, bytes(6) + phy + bytes(8) + b'\x18\x00\x00')).hex())

    def test_refusals(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        def probe(*elements: 'Any') -> 'dict[str, Any]':
            return {'subtype': PROBE_REQ, 'body': {'elements': list(elements)}}

        rates = [{'basic': False, 'value': 2}]
        cases = (
            ('a body on a Data frame', {'type': 2, 'subtype': 0, 'body': {}}, ProtocolError),
            ('a body on a protected frame', {'subtype': BEACON, 'protected': True, 'body': {}}, ProtocolError),
            ('fields of a body with no builder', {'subtype': ACTION, 'body': {'category': 4}}, ProtocolError),
            ('a body that is no mapping', {'subtype': BEACON, 'body': b'\x00'}, ProtocolError),
            ('a key a body never reads', {'subtype': BEACON, 'body': {'interval': 100}}, UnexpectedKeyword),
            ('elements of SAE', {'subtype': AUTH, 'body': {'algorithm': 3, 'elements': []}}, ProtocolError),
            ('an element that is no mapping', probe(b'\x00\x00'), ProtocolError),
            ('a key an element never reads', probe({'id': SSID, 'ssid': b''}), UnexpectedKeyword),
            ('a key element data never reads', probe({'id': SSID, 'data': {'name': b''}}), UnexpectedKeyword),
            ('an Element ID by name', probe({'id': 'SSID'}), ProtocolError),
            ('an Element ID past 255', probe({'id': 256}), ProtocolError),
            ('an extension under another ID', probe({'id': SSID, 'extension': HE_OP}), ProtocolError),
            ('data under 255 with no extension', probe({'id': EXTENSION, 'data': b'\x01'}), ProtocolError),
            ('a Length its data does not hold', probe({'id': SSID, 'length': 3, 'data': b'ab'}), ProtocolError),
            ('data past 255 octets', probe({'id': VENDOR, 'data': bytes(256)}), ProtocolError),
            ('data that is neither', probe({'id': SSID, 'data': 5}), ProtocolError),
            ('fields of an element with no builder', probe({'id': 114, 'data': {'id': b''}}), ProtocolError),
            ('fields of an extension with no builder', probe({'id': EXTENSION, 'extension': 2, 'data': {'id': b''}}),
             ProtocolError),
            ('an SSID of 33 octets', probe({'id': SSID, 'data': {'ssid': b'x' * 33}}), ProtocolError),
            ('no rate', probe({'id': RATES, 'data': {'rates': []}}), ProtocolError),
            ('nine Supported Rates', probe({'id': RATES, 'data': {'rates': rates * 9}}), ProtocolError),
            ('a rate past 7 bits', probe({'id': RATES, 'data': {'rates': [{'value': 128}]}}), ProtocolError),
            ('a key a rate never reads', probe({'id': RATES, 'data': {'rates': [{'rate': 2}]}}), UnexpectedKeyword),
            ('a rate that is no mapping', probe({'id': RATES, 'data': {'rates': [2]}}), ProtocolError),
            ('a TIM with no bitmap', probe({'id': TIM, 'data': {'partial_virtual_bitmap': b''}}), ProtocolError),
            ('a Country of no triplet', probe({'id': COUNTRY, 'data': {'triplets': []}}), ProtocolError),
            ('a Pad after one triplet', probe({'id': COUNTRY, 'data': {'triplets': [{}], 'pad': 0}}), ProtocolError),
            ('a triplet that is no mapping', probe({'id': COUNTRY, 'data': {'triplets': [b'\x01\x0b\x1e']}}),
             ProtocolError),
            ('a Subband triplet from channel 201',
             probe({'id': COUNTRY, 'data': {'triplets': [{'first_channel': 201}]}}), ProtocolError),
            ('an Operating triplet under 201',
             probe({'id': COUNTRY, 'data': {'triplets': [{'operating_extension_id': 200}]}}), ProtocolError),
            ('a Country String of 2 octets', probe({'id': COUNTRY, 'data': {'country': b'US', 'triplets': [{}]}}),
             ProtocolError),
            ('an RSNE of version 2', probe({'id': RSN, 'data': {'version': 2}}), ProtocolError),
            ('an RSNE field after a gap', probe({'id': RSN, 'data': {'akm_suites': []}}), ProtocolError),
            ('a PMKID of 15 octets',
             probe({'id': RSN, 'data': {'group_data_cipher': {}, 'pairwise_ciphers': [], 'akm_suites': [],
                                        'rsn_capabilities': 0, 'pmkids': [bytes(15)]}}), ProtocolError),
            ('a key a suite never reads', probe({'id': RSN, 'data': {'group_data_cipher': {'cipher': 4}}}),
             UnexpectedKeyword),
            ('a suite that is no mapping', probe({'id': RSN, 'data': {'group_data_cipher': CCMP}}), ProtocolError),
            ('an OUI of 2 octets', probe({'id': VENDOR, 'data': {'oui': b'\x00\x50'}}), ProtocolError),
            ('an HE-MCS map short of 160 MHz',
             probe({'id': EXTENSION, 'extension': HE_CAP, 'data': {'phy_capabilities': 0x08,
                                                                    'mcs_nss_set': bytes(4)}}), ProtocolError),
            ('PPE Thresholds where B55 is clear',
             probe({'id': EXTENSION, 'extension': HE_CAP, 'data': {'ppe_thresholds': b'\x00'}}), ProtocolError),
            ('no PPE Thresholds where B55 is set',
             probe({'id': EXTENSION, 'extension': HE_CAP, 'data': {'phy_capabilities': 1 << 55}}), ProtocolError),
            ('PPE Thresholds of a wrong length',
             probe({'id': EXTENSION, 'extension': HE_CAP, 'data': {'phy_capabilities': 1 << 55,
                                                                    'ppe_thresholds': b'\x18\x00'}}), ProtocolError),
            ('an HE Operation field its bit leaves out',
             probe({'id': EXTENSION, 'extension': HE_OP, 'data': {'max_cohosted_bssid_indicator': 1}}),
             ProtocolError),
            ('an HE Operation field its bit asks for',
             probe({'id': EXTENSION, 'extension': HE_OP, 'data': {'parameters': 1 << 17}}), ProtocolError),
        )
        for name, kwargs, error in cases:
            with self.subTest(case=name), self.assertRaises(error):
                self._make(**kwargs)


class RegistryTests(_Base):
    """The registrars of the three maps, and what an entry they write decodes."""

    def setUp(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        saved = [(registry, dict(registry)) for registry in (IEEE802_11.__management__, IEEE802_11.__element__,
                                                             IEEE802_11.__extension__)]

        def restore() -> None:
            for registry, entries in saved:
                registry.clear()
                registry.update(entries)

        self.addCleanup(restore)

    def test_a_name_registers_a_shipped_decoder(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype
        from pcapkit.foundation.registry import register_ieee802_11_element, register_ieee802_11_management
        from pcapkit.protocols.link.ieee802_11.data import ATIM as Data_ATIM
        from pcapkit.protocols.link.ieee802_11.data import SSID as Data_SSID

        # The Mesh ID element is 0 to 32 octets of name, as an SSID is (section 9.4.2.97).
        register_ieee802_11_element(ElementID.Mesh_ID, 'ssid')
        self.assertIsInstance(self._element(_elem(114, b'mesh')).data, Data_SSID)
        register_ieee802_11_management(ManagementSubtype.Action, 'atim')
        parsed = self._parse(_mgmt(ACTION, b'\x04\x00'))
        self.assertIsInstance(parsed.info.body, Data_ATIM)
        self.assertEqual(bytes(parsed.payload.data), b'\x04\x00')

    def test_a_pair_registers_callables(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension
        from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype
        from pcapkit.foundation.registry import (register_ieee802_11_element, register_ieee802_11_extension,
                                                 register_ieee802_11_management)
        from pcapkit.protocols.link.ieee802_11.data import Disassociation as Data_Disassociation
        from pcapkit.protocols.link.ieee802_11.data import VendorSpecific

        def parser(code: 'Any', data: bytes) -> 'Any':
            return VendorSpecific(oui=data[:3], data=data[3:])

        def constructor(code: 'Any', fields: 'Any') -> bytes:
            return fields['oui'] + fields['data']

        register_ieee802_11_extension(ElementIDExtension.Password_identifier, (parser, constructor))
        element = self._element(_ext(33, b'\x00\x50\xf2\x01'))
        self.assertEqual((element.data.oui, element.data.data), (b'\x00\x50\xf2', b'\x01'))
        raw = self._make(subtype=PROBE_REQ, body={'elements': [{'id': EXTENSION, 'extension': 33,
                                                                'data': {'oui': b'abc', 'data': b'd'}}]})
        self.assertEqual(raw, _mgmt(PROBE_REQ, _ext(33, b'abcd')))

        register_ieee802_11_element(ElementID.Mesh_ID, (parser, constructor))
        self.assertEqual(self._element(_elem(114, b'\x00\x50\xf2\x02')).data.data, b'\x02')
        raw = self._make(subtype=PROBE_REQ, body={'elements': [{'id': 114, 'data': {'oui': b'abc', 'data': b''}}]})
        self.assertEqual(raw, _mgmt(PROBE_REQ, _elem(114, b'abc')))

        # An Action body as its Category and the octets after it, which the frame keeps.
        def body_parser(code: 'Any', data: bytes) -> 'Any':
            return Data_Disassociation(reason_code=data[0], elements=()), 1

        def body_constructor(code: 'Any', fields: 'Any') -> bytes:
            return bytes([fields['reason_code']])

        register_ieee802_11_management(ManagementSubtype.Action, (body_parser, body_constructor))
        parsed = self._parse(_mgmt(ACTION, b'\x04\x00\x01'))
        self.assertEqual((parsed.info.body.reason_code, bytes(parsed.payload.data)), (4, b'\x00\x01'))
        raw = self._make(subtype=ACTION, body={'reason_code': 4, 'elements': ()}, payload=b'\x00\x01')
        self.assertEqual(raw, _mgmt(ACTION, b'\x04\x00\x01'))

    def test_refusals_and_overwrites(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension
        from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype
        from pcapkit.foundation.registry import (register_ieee802_11_element, register_ieee802_11_extension,
                                                 register_ieee802_11_management)
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
        from pcapkit.utilities.exceptions import RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        for func, code in ((register_ieee802_11_management, ManagementSubtype.Action),
                           (register_ieee802_11_element, ElementID.Mesh_ID),
                           (register_ieee802_11_extension, ElementIDExtension.Password_identifier)):
            with self.subTest(func=func.__name__):
                with self.assertRaises(RegistryError):
                    func(code, 'nosuch')
                with self.assertRaises(RegistryError):
                    func(ElementID.SSID if code is not ElementID.Mesh_ID else ManagementSubtype.Beacon, 'ssid')
                with self.assertRaises(RegistryError):
                    func(code, (1, 2))

        for register, registry, code, same, other in (
                (IEEE802_11.register_management, IEEE802_11.__management__, ManagementSubtype.Beacon, 'beacon', 'atim'),
                (IEEE802_11.register_element, IEEE802_11.__element__, ElementID.SSID, 'ssid', 'rates'),
                (IEEE802_11.register_extension, IEEE802_11.__extension__, ElementIDExtension.HE_Operation,
                 'he_operation', 'he_capabilities')):
            with self.subTest(register=register.__name__), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                register(code, same)
                self.assertEqual(caught, [])
                register(code, other)
                self.assertEqual([entry.category for entry in caught], [RegistryWarning])
                self.assertEqual(registry[code], other)


class FCSTests(_Base):
    """The FCS a radiotap header's Flags field announces, read as ``fcs`` (section 9.2.4.8)."""

    def _radiotap(self, raw: bytes) -> 'Any':
        """The frame ``raw`` carries behind its radiotap header, after checking ``raw`` rebuilds."""
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        parsed = Radiotap(raw, len(raw))
        self.assertEqual(parsed.data, raw)
        for data in (parsed.info, parsed.info.to_dict()):
            with self.subTest(rebuild=type(data).__name__):
                self.assertEqual(Radiotap.from_data(data).data.hex(), raw.hex())
        return parsed.payload

    def test_a_beacon_s_fcs_is_no_element(self) -> None:
        body = BEACON_FIXED + _elem(SSID, b'home')
        plain = self._radiotap(RADIOTAP + _mgmt(BEACON, body) + FCS)
        self.assertEqual([element.data.ssid for element in plain.info.body.elements], [b'home', b'hi'])
        self.assertNotIn('fcs', plain.info)

        frame = self._radiotap(RADIOTAP_FCS + _mgmt(BEACON, body) + FCS)
        self.assertEqual([element.data.ssid for element in frame.info.body.elements], [b'home'])
        self.assertEqual(frame.info.fcs, FCS_VALUE)
        self.assertEqual(frame.length, 24 + len(body))
        self.assertEqual(type(frame.payload).__name__, 'NoPayload')

    def test_a_frame_imported_without_a_length(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        raw = _mgmt(BEACON, BEACON_FIXED + _elem(SSID, b'home')) + FCS
        radiotap = Radiotap(RADIOTAP_FCS + raw, len(RADIOTAP_FCS + raw))
        # Without a length, the frame is the rest of the payload, as in Protocol._import_next_layer.
        frame = radiotap._import_next_layer(LinkType.IEEE802_11)  # pylint: disable=protected-access
        self.assertEqual((frame.data, frame.info.fcs, len(frame.info.body.elements)), (raw, FCS_VALUE, 1))

    def test_the_fcs_ends_each_frame_four_octets_past_its_header(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

        snap = bytes.fromhex('aaaa03000000') + b'\x88\xb5' + b'local'
        data = bytes([0x08, 0x00]) + bytes(2) + b'\xff' * 6 + SA + SA + b'\x10\x00'
        ack = bytes([0xd4, 0x00]) + bytes(2) + SA
        cases = {
            'a Data frame, its LLC PDU short of the FCS': (data + snap, 'LLC', snap),
            'a protected Beacon': (_mgmt(BEACON, b'ciphertext', PROTECTED), 'Raw', b'ciphertext'),
            'an Ack, the FCS right after its header': (ack, 'NoPayload', b''),
        }
        for name, (raw, layer, payload) in cases.items():
            with self.subTest(case=name):
                frame = self._radiotap(RADIOTAP_FCS + raw + FCS)
                self.assertEqual(frame.info.fcs, FCS_VALUE)
                self.assertEqual((type(frame.payload).__name__, bytes(frame.payload.data)), (layer, payload))
                self.assertEqual(IEEE802_11.from_data(frame.info).data, raw + FCS)

        # Three octets past the header hold no FCS, as in Wireshark's packet-ieee80211.c.
        frame = self._radiotap(RADIOTAP_FCS + _mgmt(BEACON, b'abc'))
        self.assertNotIn('fcs', frame.info)
        self.assertEqual(bytes(frame.payload.data), b'abc')

    def test_a_frame_built_with_an_fcs(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
        from pcapkit.protocols.link.radiotap.protocol import Radiotap
        from pcapkit.utilities.exceptions import ProtocolError

        body = {'timestamp': 0x0102030405060708, 'beacon_interval': 100, 'capability': 0x0411,
                'elements': [{'id': SSID, 'data': {'ssid': b'home'}}]}
        raw = self._make(subtype=BEACON, body=body, fcs=FCS_VALUE)
        self.assertEqual(raw.hex(), (_mgmt(BEACON, BEACON_FIXED + _elem(SSID, b'home')) + FCS).hex())
        frame = self._radiotap(RADIOTAP_FCS + raw)
        made = IEEE802_11.from_fields(**IEEE802_11._make_data(frame.info))  # pylint: disable=protected-access
        self.assertEqual((made.data, made.info.fcs, len(made.info.body.elements)), (raw, FCS_VALUE, 1))
        wrapped = Radiotap.from_fields(present=[0x02], fields=b'\x10', payload=raw)
        self.assertEqual(wrapped.data, RADIOTAP_FCS + raw)
        self.assertEqual(wrapped.payload.info.fcs, FCS_VALUE)

        for fcs in (True, -1, 1 << 32, b'\x00\x02hi'):
            with self.subTest(fcs=fcs), self.assertRaises(ProtocolError):
                self._make(subtype=BEACON, fcs=fcs)


#: A Beacon of an SSID and a Supported Rates element, ending with :data:`FCS`.
CUT_BODY = BEACON_FIXED + _elem(SSID, b'home') + _elem(RATES, b'\x82\x84')
CUT_FRAME = _mgmt(BEACON, CUT_BODY) + FCS


class CutCaptureFCSTests(unittest.TestCase):
    """A frame its PCAP record says the capture cut short reads no FCS, as in Wireshark's packet-ieee80211.c."""

    def _capture(self, cut: int, original: 'int | None' = None) -> 'Any':
        """The 802.11 frame of a PCAP record of :data:`CUT_FRAME` cut ``cut`` octets short.

        The record says ``original`` octets were on the wire, the whole frame's by
        default. Its frame, and the 802.11 frame on its own, rebuild byte-exact from
        their parse, and the latter from its ``to_dict()`` too, holding what the
        parse held.

        """
        import io
        import struct

        import pcapkit
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame

        packet = RADIOTAP_FCS + CUT_FRAME
        captured = packet[:len(packet) - cut]
        record = struct.pack('<IIII', 1, 0, len(captured), len(packet) if original is None else original) + captured
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # the end of the one-record capture
            frame = pcapkit.extract(fin=io.BytesIO(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 127)
                                                   + record)).frame[0]
        self.assertTrue(frame.protochain.chain.startswith('Radiotap:802.11'))
        self.assertEqual(Frame.from_data(frame.info, num=frame.info.number, header=frame.header).data, record)
        parsed = frame.payload.payload
        for data in (parsed.info, parsed.info.to_dict()):
            with self.subTest(cut=cut, rebuild=type(data).__name__):
                rebuilt = IEEE802_11.from_data(data)
                self.assertEqual(rebuilt.data, parsed.data)
                self.assertEqual((rebuilt.info.get('fcs'), rebuilt.info.get('trailer'), rebuilt.info.body),
                                 (parsed.info.get('fcs'), parsed.info.get('trailer'), parsed.info.body))
        return parsed

    def test_a_cut_inside_the_fcs_keeps_its_octets_as_trailer(self) -> None:
        for cut in (1, 2, 3):
            with self.subTest(cut=cut):
                frame = self._capture(cut)
                self.assertNotIn('fcs', frame.info)
                self.assertEqual(frame.info.trailer, FCS[:4 - cut])
                self.assertEqual(len(frame.info.body.elements), 2)
                self.assertEqual(type(frame.payload).__name__, 'NoPayload')

        # Captured whole, or with an original length below the captured one, the frame ends with its FCS.
        for original in (None, len(RADIOTAP_FCS + CUT_FRAME) - 4):
            with self.subTest(original=original):
                frame = self._capture(0, original)
                self.assertEqual((frame.info.fcs, frame.info.get('trailer')), (FCS_VALUE, None))

    def test_the_frame_rebuilt_whole_reads_as_its_parse(self) -> None:
        """Rebuilt whole from its radiotap header, a cut frame reads as its parse did (#4101).

        The rebuild has no frame's lengths, so the cut its parse recorded, on the trailer
        the FCS octets captured are or before it, tells the frame holds no FCS. At every
        cut past the MAC header, the rebuild from the data model and its dict gives the
        parse's octets, data model and dict, and warns of nothing.
        """
        import io
        import struct

        import pcapkit

        packet = RADIOTAP_FCS + CUT_FRAME
        for cut in range(len(CUT_FRAME) - 24 + 1):
            captured = packet[:len(packet) - cut]
            record = struct.pack('<IIII', 1, 0, len(captured), len(packet)) + captured
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')  # the end of the one-record capture
                link = pcapkit.extract(fin=io.BytesIO(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 127)
                                                      + record)).frame[0].payload
            for data in (link.info, link.info.to_dict()):
                with self.subTest(cut=cut, rebuild=type(data).__name__), warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    rebuilt = type(link).from_data(data)
                    self.assertEqual((rebuilt.data, rebuilt.info.to_dict(), [str(item.message) for item in caught]),
                                     (link.data, link.info.to_dict(), []))
                    self.assertEqual(rebuilt.info, link.info)

    def test_a_cut_exactly_at_the_fcs_reads_none(self) -> None:
        frame = self._capture(4)
        self.assertEqual((frame.info.get('fcs'), frame.info.get('trailer')), (None, None))
        self.assertEqual([element.length for element in frame.info.body.elements], [4, 2])
        self.assertEqual(type(frame.payload).__name__, 'NoPayload')

    def test_a_cut_inside_the_body_reads_no_fcs(self) -> None:
        # The cut leaves the Supported Rates element its Element ID and Length alone.
        frame = self._capture(6)
        self.assertEqual((frame.info.get('fcs'), frame.info.get('trailer')), (None, None))
        self.assertEqual(len(frame.info.body.elements), 1)
        self.assertEqual((type(frame.payload).__name__, bytes(frame.payload.data)), ('Raw', bytes([RATES, 2])))

    def test_a_trailer_built(self) -> None:
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'type': 0, 'subtype': ATIM, 'addr2': '00:11:22:33:44:55', 'addr3': '00:11:22:33:44:55'}
        made = IEEE802_11.from_fields(**fields, trailer=b'\x00\x02')
        self.assertEqual((made.data[-2:], made.info.trailer, made.length), (b'\x00\x02', b'\x00\x02', 24))
        for kwargs in ({'trailer': 'ab'}, {'trailer': b'\x00\x02hi'}, {'trailer': b'\x00', 'fcs': FCS_VALUE}):
            with self.subTest(**kwargs), self.assertRaises(ProtocolError):
                IEEE802_11.from_fields(**fields, **kwargs)


class ElementIDNameTests(unittest.TestCase):
    """An Element ID the ANA sheet keeps a working name for carries the published one."""

    def test_names(self) -> None:
        from pcapkit.const.ieee802_11.element_id import ElementID
        from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension

        # Challenge Text, which IEEE Std 802.11-2020 allocates and Shared Key authentication
        # carries, and the names Wireshark's ie_tag_num_vals and tag_num_vals_eid_ext give;
        # Intra-Access Category Priority is IEEE Std 802.11aa's.
        cases = (
            (ElementID, 16, 'Challenge_Text'),
            (ElementID, 42, 'ERP'),
            (ElementID, 61, 'HT_Operation'),
            (ElementID, 62, 'Secondary_Channel_Offset'),
            (ElementID, 63, 'BSS_Average_Access_Delay'),
            (ElementID, 70, 'RM_Enabled_Capabilities'),
            (ElementID, 184, 'Intra_Access_Category_Priority'),
            (ElementID, 195, 'Transmit_Power_Envelope'),
            (ElementIDExtension, 55, 'Multiple_BSSID_Configuration'),
        )
        for registry, value, name in cases:
            with self.subTest(value=value):
                self.assertEqual(registry(value).name, name)
                self.assertEqual(registry[name], value)


if __name__ == '__main__':
    unittest.main()
