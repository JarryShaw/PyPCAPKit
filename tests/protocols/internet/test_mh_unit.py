from __future__ import annotations

import datetime
import io
from ipaddress import ip_address
import importlib.util
from types import SimpleNamespace
import unittest
from unittest import mock

from tests._support import spki_key

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


class DummyDict(dict):
    __getattr__ = dict.__getitem__


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class MHUnitTests(unittest.TestCase):
    def test_mh_index_length_and_make_data(self) -> None:
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        data = DummyDict(
            next=TransType.UDP,
            type=Packet.Binding_Refresh_Request,
            reserved=0x5a,
            chksum=b'\x12\x34',
            __next_type__=None,
        )
        proto = object.__new__(MH)

        self.assertEqual(MH.__index__(), TransType.Mobility_Header)
        self.assertEqual(proto.__length_hint__(), 8)
        values = MH._make_data(data)
        self.assertEqual(values['next'], TransType.UDP)
        self.assertEqual(values['type'], Packet.Binding_Refresh_Request)
        self.assertEqual(values['reserved'], 0x5a)
        self.assertEqual(values['checksum'], b'\x12\x34')
        self.assertIs(values['data'], data)
        self.assertIn('payload', values)

    def test_mh_register_message_warns_on_overwrite(self) -> None:
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        original = MH.__dict__['__message__'][Packet.Binding_Refresh_Request]
        try:
            with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
                MH.register_message(Packet.Binding_Refresh_Request, 'hoti')
            warn.assert_called_once()
            self.assertEqual(MH.__dict__['__message__'][Packet.Binding_Refresh_Request], 'hoti')
        finally:
            MH.__dict__['__message__'][Packet.Binding_Refresh_Request] = original

    def test_mh_register_option_warns_on_overwrite(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        original = MH.__dict__['__option__'][Option.Pad1]
        try:
            with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
                MH.register_option(Option.Pad1, 'bra')
            warn.assert_called_once()
            self.assertEqual(MH.__dict__['__option__'][Option.Pad1], 'bra')
        finally:
            MH.__dict__['__option__'][Option.Pad1] = original

    def test_mh_register_extension_warns_on_overwrite(self) -> None:
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.protocols.internet.mh.protocol import MH

        original = MH.__dict__['__extension__'][CGAExtension.Multi_Prefix]
        try:
            with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
                MH.register_extension(CGAExtension.Multi_Prefix, 'exp')
            warn.assert_called_once()
            self.assertEqual(MH.__dict__['__extension__'][CGAExtension.Multi_Prefix], 'exp')
        finally:
            MH.__dict__['__extension__'][CGAExtension.Multi_Prefix] = original

    def test_unregistered_mh_codes_do_not_mutate_the_class_registries(self) -> None:
        """Parsing must not write to ``__message__``, ``__option__`` or ``__extension__``.

        #425's defect on MH's registries. Each is a
        :class:`collections.defaultdict` on a class attribute shared by every
        :class:`~pcapkit.protocols.internet.mh.protocol.MH` instance in the process, so
        ``registry[code]`` inserted every unrecognised message type, option type
        and CGA extension type -- and the value it inserted was the one the
        default factory returns anyway, so it bought nothing while making
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH.register_message` and its
        siblings warn about an overwrite that never happened.

        ``__extension__`` is reached through the construction path rather than a
        parse: :meth:`~pcapkit.protocols.internet.mh.protocol.MH._make_cga_extensions`
        reads that registry as
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._read_cga_extensions` does, and
        had the identical defect.

        """
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        def parse(hexstr: str) -> None:
            raw = bytes.fromhex(hexstr)
            self.assertEqual(len(raw) % 8, 0, 'mobility header must be 8-octet aligned')
            # the header length field counts 8-octet units after the first, so it
            # has to describe the octets actually supplied
            self.assertEqual((raw[1] + 1) * 8, len(raw))
            MH(io.BytesIO(raw), len(raw), extension=True)

        for label, register, code, registry, exercise in (
            # next, header length 1 (i.e. 16 octets), type 200, reserved,
            # checksum, then ten octets of message body nothing can interpret
            ('message', MH.register_message, Packet(200), MH.__dict__['__message__'],
             lambda: parse('1101' 'c8' '00' '1234' '00000000000000000000')),
            # a Binding Refresh Request carrying one 8-octet option of type 0xC8.
            # The code has to be outside the registry itself, not merely one this
            # module happens not to handle: every registered option type has a
            # dispatch entry, so a registered code would already be in the table
            # and prove nothing about insertion on a miss.
            ('option', MH.register_option, Option(0xC8), MH.__dict__['__option__'],
             lambda: parse('1101' '00' '00' '1234' '0000' 'c806' '000000000000')),
            ('extension', MH.register_extension, CGAExtension(0xFF),
             MH.__dict__['__extension__'],
             lambda: object.__new__(MH)._make_cga_extensions(
                 [(CGAExtension(0xFF), dict(data=b''))])),
        ):
            with self.subTest(registry=label):
                before = set(registry)
                self.assertNotIn(code, before)

                try:
                    exercise()
                    self.assertEqual(set(registry), before)

                    with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
                        register(code, 'none' if label != 'message' else 'unknown')
                    self.assertEqual(warn.call_count, 0)
                finally:
                    registry.pop(code, None)

    def test_mh_read_make_properties_and_extension_accessors(self) -> None:
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh.schema import BindingRefreshRequestMessage
        from pcapkit.protocols.internet.mh.schema import MH as Schema_MH
        from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall

        proto = object.__new__(MH)
        proto._info = DummyDict(length=16)
        proto._extf = False
        proto.__header__ = Schema_MH(
            next=TransType.UDP,
            length=1,
            type=Packet.Binding_Refresh_Request,
            chksum=b'\x12\x34',
            data=BindingRefreshRequestMessage(options=[]),
            payload=b'',
        )
        proto._data = b'\x00' * 16
        proto.__cached__ = {}

        self.assertEqual(proto.name, 'Mobility Header')
        self.assertEqual(proto.length, 16)
        self.assertEqual(proto.read(extension=True).type, Packet.Binding_Refresh_Request)
        self.assertEqual(proto.read(length=16, extension=True).type, Packet.Binding_Refresh_Request)
        with mock.patch.object(MH, '_decode_next_layer', return_value='decoded') as decode:
            self.assertEqual(proto.read(), 'decoded')
        decode.assert_called_once()

        made_bytes = proto.make(type=Packet.Binding_Refresh_Request, data=b'\x00\x00')
        self.assertEqual(made_bytes.length, 0)
        made_dict = proto.make(type=Packet.Binding_Refresh_Request, data={'options': []})
        self.assertEqual(made_dict.type, Packet.Binding_Refresh_Request)
        made_schema = proto.make(type=Packet.Binding_Refresh_Request,
                                 data=BindingRefreshRequestMessage(options=[]))
        self.assertEqual(made_schema.type, Packet.Binding_Refresh_Request)
        with self.assertRaises(ProtocolError):
            proto.make(data=object())

        proto._extf = True
        with self.assertRaises(UnsupportedCall):
            _ = proto.payload
        with self.assertRaises(UnsupportedCall):
            _ = proto.protocol
        with self.assertRaises(UnsupportedCall):
            _ = proto.protochain

    def test_mh_message_readers_and_constructors_cover_known_types(self) -> None:
        from pcapkit.const.mh.binding_error import BindingError
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.status_code import StatusCode
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        proto._read_mh_options = mock.Mock(return_value='opts')
        proto._make_mh_options = mock.Mock(return_value=['made'])

        def header(type_: Packet) -> SimpleNamespace:
            return SimpleNamespace(next=TransType.UDP, length=2, type=type_, reserved=0, chksum=b'\x12\x34')

        unknown = proto._read_msg_unknown(SimpleNamespace(data=b'raw'), header=header(Packet.get(250)))
        self.assertEqual(unknown.data, b'raw')
        self.assertEqual(proto._read_msg_brr(SimpleNamespace(reserved=0, options=[]),
                                             header=header(Packet.Binding_Refresh_Request)).options, 'opts')
        self.assertEqual(proto._read_msg_hoti(SimpleNamespace(reserved=b'\x00\x00', cookie=b'12345678', options=[]),
                                              header=header(Packet.Home_Test_Init)).cookie, b'12345678')
        self.assertEqual(proto._read_msg_coti(SimpleNamespace(reserved=b'\x00\x00', cookie=b'abcdefgh', options=[]),
                                              header=header(Packet.Care_of_Test_Init)).cookie, b'abcdefgh')
        hot = proto._read_msg_hot(SimpleNamespace(nonce_index=1, cookie=b'12345678',
                                                  token=b'abcdefgh', options=[]),
                                  header=header(Packet.Home_Test))
        self.assertEqual(hot.token, b'abcdefgh')
        cot = proto._read_msg_cot(SimpleNamespace(nonce_index=2, cookie=b'12345678',
                                                  token=b'ABCDEFGH', options=[]),
                                  header=header(Packet.Care_of_Test))
        self.assertEqual(cot.nonce_index, 2)
        bu = proto._read_msg_bu(SimpleNamespace(seq=3, flags={'A': 1, 'H': 1, 'L': 0, 'K': 1, 'M': 0,
                                                       'R': 0, 'P': 0, 'F': 0, 'T': 0, 'B': 0,
                                                       'S': 0, 'D': 0, 'reserved': 0},
                                                lifetime=4, options=[]),
                                header=header(Packet.Binding_Update))
        self.assertTrue(bu.ack)
        self.assertEqual(bu.lifetime, datetime.timedelta(seconds=16))
        ba = proto._read_msg_ba(SimpleNamespace(status=StatusCode.Reason_unspecified,
                                                flags={'K': 1, 'R': 0, 'P': 0, 'T': 0, 'B': 0,
                                                       'S': 0, 'D': 0, 'reserved': 0},
                                                seq=4, lifetime=5,
                                                options=[]),
                                header=header(Packet.Binding_Acknowledgement))
        self.assertTrue(ba.key_mngt)
        self.assertEqual(ba.lifetime, datetime.timedelta(seconds=20))
        be = proto._read_msg_be(SimpleNamespace(status=BindingError.Unrecognized_MH_Type_value,
                                                reserved=b'\x00',
                                                home=ip_address('2001:db8::1'),
                                                options=[]),
                                header=header(Packet.Binding_Error))
        self.assertEqual(str(be.home), '2001:db8::1')

        self.assertEqual(proto._make_msg_unknown(None, data=b'xx').data, b'xx')
        self.assertEqual(proto._make_msg_unknown(SimpleNamespace(data=b'yy')).data, b'yy')
        self.assertEqual(proto._make_msg_brr(None, options=[]).options, ['made'])
        self.assertEqual(proto._make_msg_brr(SimpleNamespace(msg_reserved=0, options=[])).options, ['made'])
        self.assertEqual(proto._make_msg_hoti(None, cookie=b'12345678', options=[]).cookie, b'12345678')
        self.assertEqual(proto._make_msg_hoti(SimpleNamespace(cookie=b'abcdefgh', options=[])).cookie, b'abcdefgh')
        self.assertEqual(proto._make_msg_coti(None, cookie=b'ABCDEFGH', options=[]).cookie, b'ABCDEFGH')
        self.assertEqual(proto._make_msg_coti(SimpleNamespace(cookie=b'87654321', options=[])).cookie, b'87654321')
        self.assertEqual(proto._make_msg_hot(None, nonce_index=7, cookie=b'12345678',
                                             token=b'abcdefgh', options=[]).nonce_index, 7)
        self.assertEqual(proto._make_msg_hot(SimpleNamespace(nonce_index=8, cookie=b'abcdefgh',
                                                             token=b'ABCDEFGH', options=[])).nonce_index, 8)
        self.assertEqual(proto._make_msg_cot(None, nonce_index=9, cookie=b'12345678',
                                             token=b'abcdefgh', options=[]).nonce_index, 9)
        self.assertEqual(proto._make_msg_cot(SimpleNamespace(nonce_index=10, cookie=b'abcdefgh',
                                                             token=b'ABCDEFGH', options=[])).nonce_index, 10)
        self.assertEqual(proto._make_msg_bu(None, seq=11, ack=True, home=True,
                                            lifetime=datetime.timedelta(seconds=9),
                                            options=[]).lifetime, 3)
        self.assertEqual(proto._make_msg_bu(SimpleNamespace(seq=12, ack=False, home=True,
                                                            lla_compat=True, key_mngt=False,
                                                            map_reg=False, mobile_router=False,
                                                            proxy_reg=False, udp_encap=False,
                                                            tlv_format=False, bulk_binding=False,
                                                            multicast=False, dmm=False,
                                                            flags_reserved=0,
                                                            lifetime=datetime.timedelta(seconds=8),
                                                            options=[])).seq, 12)
        self.assertEqual(proto._make_msg_ba(None, status=StatusCode.Reason_unspecified,
                                            key_mngt=True, seq=13, lifetime=8,
                                            options=[]).seq, 13)
        self.assertEqual(proto._make_msg_ba(SimpleNamespace(status=StatusCode.Reason_unspecified,
                                                            key_mngt=False, mobile_router=False,
                                                            proxy_reg=False, tlv_format=False,
                                                            bulk_binding=False, multicast=False,
                                                            dmm=False, flags_reserved=0, seq=14,
                                                            lifetime=datetime.timedelta(seconds=8),
                                                            options=[])).seq, 14)
        self.assertEqual(str(proto._make_msg_be(None, status=BindingError.Unrecognized_MH_Type_value,
                                                home='2001:db8::2', options=[]).home), '2001:db8::2')
        self.assertEqual(str(proto._make_msg_be(SimpleNamespace(
            status=BindingError.Unknown_binding_for_Home_Address_destination_option,
            home=ip_address('2001:db8::3'),
            options=[],
        )).home), '2001:db8::3')

    def test_mh_option_readers_cover_known_options_and_guards(self) -> None:
        from pcapkit.const.mh.auth_subtype import AuthSubtype
        from pcapkit.const.mh.binding_error import BindingError
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.lla_code import LLACode
        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.corekit.cga import schema as cgaschema
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh import schema
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = object.__new__(MH)
        options = OrderedMultiDict()

        parsed = proto._read_mh_options([
            schema.PadOption(type=Option.Pad1, length=0),
            schema.BindingRefreshAdviceOption(type=Option.Binding_Refresh_Advice,
                                              length=2, interval=30),
        ])
        self.assertEqual(list(parsed.keys()), [Option.Pad1, Option.Binding_Refresh_Advice])

        self.assertEqual(proto._read_opt_none(
            schema.UnassignedOption(type=Option.get(250), length=2, data=b'xx'),
            options=options,
        ).data, b'xx')
        self.assertEqual(proto._read_opt_pad(schema.PadOption(type=Option.Pad1, length=0),
                                             options=options).length, 1)
        self.assertEqual(proto._read_opt_pad(schema.PadOption(type=Option.PadN, length=2),
                                             options=options).length, 4)
        for bad in [
            schema.PadOption(type=Option.Binding_Refresh_Advice, length=0),
            schema.PadOption(type=Option.Pad1, length=1),
        ]:
            with self.assertRaises(ProtocolError):
                proto._read_opt_pad(bad, options=options)

        # RFC 6275, section 6.2.4 -- the Refresh Interval is measured in units
        # of four seconds, the same unit the BU/BA lifetime uses.
        self.assertEqual(proto._read_opt_bra(
            schema.BindingRefreshAdviceOption(type=Option.Binding_Refresh_Advice,
                                              length=2, interval=7),
            options=options,
        ).interval, datetime.timedelta(seconds=28))
        self.assertEqual(str(proto._read_opt_aca(
            schema.AlternateCareofAddressOption(type=Option.Alternate_Care_of_Address,
                                                length=16, address='2001:db8::1'),
            options=options,
        ).address), '2001:db8::1')
        self.assertEqual(proto._read_opt_ni(
            schema.NonceIndicesOption(type=Option.Nonce_Indices, length=4, home=1, careof=2),
            options=options,
        ).careof, 2)
        self.assertEqual(proto._read_opt_bad(
            schema.AuthorizationDataOption(type=Option.Authorization_Data, length=8, data=b'12345678'),
            options=options,
        ).data, b'12345678')
        mnp = proto._read_opt_mnp(
            schema.MobileNetworkPrefixOption(type=Option.Mobile_Network_Prefix_Option,
                                             length=18, prefix_length=64,
                                             prefix='2001:db8::'),
            options=options,
        )
        self.assertEqual((mnp.prefix_length, str(mnp.prefix)), (64, '2001:db8::'))
        self.assertEqual(proto._read_opt_lla(
            schema.LinkLayerAddressOption(type=Option.Mobility_Header_Link_Layer_Address_option,
                                          length=7, code=LLACode.MN, lla=b'abcdef'),
            options=options,
        ).lla, b'abcdef')
        self.assertEqual(proto._read_opt_mn_id(
            schema.MNIDOption(type=Option.MN_ID_OPTION_TYPE, length=17,
                              subtype=MNIDSubtype.IPv6_Address,
                              identifier='2001:db8::2'),
            options=options,
        ).subtype, MNIDSubtype.IPv6_Address)
        self.assertEqual(proto._read_opt_auth(
            schema.AuthOption(type=Option.AUTH_OPTION_TYPE, length=7,
                              subtype=AuthSubtype.MN_HA, spi=99, data=b'ab'),
            options=options,
        ).spi, 99)
        mesg = SimpleNamespace(type=Option.MESG_ID_OPTION_TYPE, length=8,
                               timestamp=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                               seconds=1, fraction=2)
        self.assertEqual(proto._read_opt_mesg_id(mesg, options=options).ntp_timestamp.seconds, 1)
        self.assertEqual(proto._read_opt_cga_pr(
            schema.CGAParametersRequestOption(type=Option.CGA_Parameters_Request, length=0),
            options=options,
        ).length, 2)

        cga_param = SimpleNamespace(
            modifier=0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08,
            prefix=1,
            collision_count=1,
            public_key=b'key',
            extensions=[],
        )
        cga = proto._read_opt_cga_param(
            SimpleNamespace(type=Option.CGA_Parameters, length=1, parameters=[cga_param]),
            options=options,
        )
        self.assertEqual(cga.parameters[0].collision_count, 1)
        # RFC 3972 section 3 rules out a count past 2, which a parse reads on (#3271)
        cga_param.collision_count = 3
        with self.assertWarnsRegex(ProtocolWarning, r'^MH: \[Opt 12\] Collision Count: 3 is not 0, 1 or 2$'):
            cga = proto._read_opt_cga_param(SimpleNamespace(type=Option.CGA_Parameters,
                                                            length=1, parameters=[cga_param]),
                                            options=options)
        self.assertEqual(cga.parameters[0].collision_count, 3)

        self.assertEqual(proto._read_opt_signature(
            schema.SignatureOption(type=Option.Signature, length=3, signature=b'sig'),
            options=options,
        ).signature, b'sig')
        self.assertEqual(proto._read_opt_phkt(
            schema.PermanentHomeKeygenTokenOption(type=Option.Permanent_Home_Keygen_Token,
                                                  length=3, token=b'tok'),
            options=options,
        ).token, b'tok')
        self.assertEqual(proto._read_opt_ct_init(
            schema.CareofTestInitOption(type=Option.Care_of_Test_Init, length=0),
            options=options,
        ).length, 2)
        self.assertEqual(proto._read_opt_ct(
            schema.CareofTestOption(type=Option.Care_of_Test, length=8, token=b'12345678'),
            options=options,
        ).token, b'12345678')

        ext = proto._read_cga_extensions([
            cgaschema.UnknownExtension(type=CGAExtension.Exp_FFFD, length=2, data=b'xx'),
            cgaschema.MultiPrefixExtension(type=CGAExtension.Multi_Prefix, length=20,
                                        flags={'P': 1, 'reserved': 0}, prefixes=[1, 2]),
        ])
        self.assertEqual(list(ext.keys()), [CGAExtension.Exp_FFFD, CGAExtension.Multi_Prefix])
        self.assertEqual(proto._read_ext_none(
            cgaschema.UnknownExtension(type=CGAExtension.Exp_FFFE, length=2, data=b'yy'),
            extensions=ext,
        ).data, b'yy')
        self.assertTrue(proto._read_ext_multiprefix(
            cgaschema.MultiPrefixExtension(type=CGAExtension.Multi_Prefix, length=20,
                                        flags={'P': 1, 'reserved': 0}, prefixes=[1]),
            extensions=ext,
        ).flag)

        # NOTE: The option list reports an Option Length its fields disagree with, so a
        # reader reads such an option (#3259).
        length_cases = [
            (proto._read_opt_bra, schema.BindingRefreshAdviceOption(
                type=Option.Binding_Refresh_Advice, length=1, interval=7)),
            (proto._read_opt_aca, schema.AlternateCareofAddressOption(
                type=Option.Alternate_Care_of_Address, length=15, address='2001:db8::1')),
            (proto._read_opt_ni, schema.NonceIndicesOption(
                type=Option.Nonce_Indices, length=3, home=1, careof=2)),
            (proto._read_opt_mnp, schema.MobileNetworkPrefixOption(
                type=Option.Mobile_Network_Prefix_Option, length=17,
                prefix_length=64, prefix='2001:db8::')),
            (proto._read_opt_mesg_id, mesg | {'length': 7} if isinstance(mesg, dict) else SimpleNamespace(
                type=Option.MESG_ID_OPTION_TYPE, length=7,
                timestamp=datetime.datetime.now(datetime.timezone.utc),
                seconds=1, fraction=2)),
            (proto._read_opt_cga_pr, schema.CGAParametersRequestOption(
                type=Option.CGA_Parameters_Request, length=1)),
            (proto._read_opt_ct_init, schema.CareofTestInitOption(
                type=Option.Care_of_Test_Init, length=1)),
            (proto._read_opt_ct, schema.CareofTestOption(
                type=Option.Care_of_Test, length=7, token=b'12345678')),
        ]
        for reader, bad_schema in length_cases:
            reader(bad_schema, options=options)

        # RFC 5568 section 6.4.4 gives MH-LLA the MN's code alone, which a parse reads on (#3271)
        with self.assertWarnsRegex(ProtocolWarning, r'^MH: \[Opt 7\] Option-Code: 3 is not 2 \(MN\)$'):
            lla = proto._read_opt_lla(schema.LinkLayerAddressOption(
                type=Option.Mobility_Header_Link_Layer_Address_option, length=7,
                code=LLACode.NAR, lla=b'abcdef'), options=options)
        self.assertIs(lla.code, LLACode.NAR)

    def test_mh_option_constructors_cover_known_options_and_dispatch(self) -> None:
        from pcapkit.const.mh.auth_subtype import AuthSubtype
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.corekit.cga import data as cgadata
        from pcapkit.corekit.cga import schema as cgaschema
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.corekit.ntp_timestamp import NTPTimestamp
        from pcapkit.protocols.internet.mh import data
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh import schema
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(MH)
        self.assertEqual(proto._make_opt_none(Option.get(250), data=b'xx').data, b'xx')
        self.assertEqual(proto._make_opt_none(Option.get(250),
                                              data.UnassignedOption(type=Option.get(250),
                                                                    length=4,
                                                                    data=b'yy')).data, b'yy')
        with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
            self.assertEqual(proto._make_opt_pad(Option.Pad1, length=2).type, Option.PadN)
            self.assertEqual(proto._make_opt_pad(Option.PadN, length=2).type, Option.PadN)
        self.assertEqual(warn.call_count, 1)

        self.assertEqual(proto._make_opt_bra(Option.Binding_Refresh_Advice, interval=9).interval, 9)
        self.assertEqual(proto._make_opt_bra(
            Option.Binding_Refresh_Advice, interval=datetime.timedelta(seconds=36),
        ).interval, 9)
        self.assertEqual(str(proto._make_opt_aca(Option.Alternate_Care_of_Address,
                                                 address='2001:db8::1').address), '2001:db8::1')
        self.assertEqual(proto._make_opt_ni(Option.Nonce_Indices, home=1, careof=2).careof, 2)
        self.assertEqual(proto._make_opt_bad(Option.Authorization_Data, data=b'12345678').data, b'12345678')
        with self.assertRaises(ProtocolError):
            proto._make_opt_bad(Option.Authorization_Data, data=bytes(256))
        self.assertEqual(str(proto._make_opt_mnp(Option.Mobile_Network_Prefix_Option,
                                                 prefix='2001:db8::/64').prefix), '2001:db8::')
        with self.assertRaises(ProtocolError):
            proto._make_opt_mnp(Option.Mobile_Network_Prefix_Option, prefix='192.0.2.0/24')
        self.assertEqual(proto._make_opt_lla(Option.Mobility_Header_Link_Layer_Address_option,
                                             address=b'abcdef').lla, b'abcdef')
        self.assertEqual(proto._make_opt_mn_id(Option.MN_ID_OPTION_TYPE,
                                               subtype=MNIDSubtype.IPv6_Address,
                                               identifier=ip_address('2001:db8::1')).length, 17)
        self.assertEqual(proto._make_opt_mn_id(Option.MN_ID_OPTION_TYPE,
                                               subtype=MNIDSubtype.NAI,
                                               identifier='node@example').length, 13)
        # default subtype is IPv6_Address, which always packs a fixed 16-octet
        # address regardless of the identifier's Python type -- see #448.
        self.assertEqual(proto._make_opt_mn_id(Option.MN_ID_OPTION_TYPE,
                                               identifier=0x1234).length, 17)
        self.assertEqual(proto._make_opt_auth(Option.AUTH_OPTION_TYPE, subtype=AuthSubtype.MN_HA,
                                              spi=7, data=b'ab').spi, 7)
        with self.assertRaises(ProtocolError):
            proto._make_opt_auth(Option.AUTH_OPTION_TYPE, data=bytes(251))
        self.assertEqual(proto._make_opt_mesg_id(
            Option.MESG_ID_OPTION_TYPE,
            timestamp=NTPTimestamp(seconds=1, fraction=2),
        ).seconds, 1)
        self.assertGreater(proto._make_opt_mesg_id(
            Option.MESG_ID_OPTION_TYPE,
            interval=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
        ).seconds, 2_208_988_800)
        self.assertEqual(proto._make_opt_cga_pr(Option.CGA_Parameters_Request).length, 0)

        cga_data = cgadata.CGAParameter(
            modifier=0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08,
            prefix=1,
            collision_count=1,
            public_key=b'\x01\x01x',
            extensions=[],
        )
        self.assertGreaterEqual(proto._make_opt_cga_param(
            Option.CGA_Parameters,
            parameters=[b'raw', cga_data],
        ).length, 3)
        with self.assertRaises(ProtocolError):
            proto._make_opt_cga_param(Option.CGA_Parameters, parameters=[{'bad': True}])

        self.assertEqual(proto._make_opt_signature(Option.Signature, signature=b'sig').signature, b'sig')
        self.assertEqual(proto._make_opt_phkt(Option.Permanent_Home_Keygen_Token, token=b'tok').token, b'tok')
        self.assertEqual(proto._make_opt_ct_init(Option.Care_of_Test_Init).length, 0)
        self.assertEqual(proto._make_opt_ct(Option.Care_of_Test, token=b'12345678').token, b'12345678')

        option_list = proto._make_mh_options([
            b'\x00',
            schema.PadOption(type=Option.Pad1, length=0),
            (Option.Binding_Refresh_Advice, {'interval': 7}),
        ])
        self.assertEqual(len(option_list), 3)
        option_dict = OrderedMultiDict([
            (Option.Binding_Refresh_Advice,
             data.BindingRefreshAdviceOption(type=Option.Binding_Refresh_Advice,
                                              length=4,
                                              interval=datetime.timedelta(seconds=44))),
        ])
        self.assertEqual(proto._make_mh_options(option_dict)[0].interval, 11)

        self.assertEqual(proto._make_ext_none(CGAExtension.Exp_FFFD, data=b'xx').data, b'xx')
        self.assertEqual(proto._make_ext_none(
            CGAExtension.Exp_FFFE,
            cgadata.UnknownExtension(type=CGAExtension.Exp_FFFE, length=4, data=b'yy'),
        ).data, b'yy')
        self.assertTrue(proto._make_ext_multiprefix(
            CGAExtension.Multi_Prefix,
            flag=True,
            prefixes=[1, 2],
        ).flags['P'])
        self.assertTrue(proto._make_ext_multiprefix(
            CGAExtension.Multi_Prefix,
            cgadata.MultiPrefixExtension(type=CGAExtension.Multi_Prefix,
                                      length=20, flag=True, reserved=0, prefixes=(3,)),
        ).flags['P'])
        ext_list, ext_len = proto._make_cga_extensions([
            b'\xff\xfd\x00\x02xx',
            cgaschema.UnknownExtension(type=CGAExtension.Exp_FFFE, length=2, data=b'yy'),
            (CGAExtension.Multi_Prefix, {'flag': True, 'prefixes': [1]}),
        ])
        self.assertEqual(len(ext_list), 3)
        self.assertGreater(ext_len, 0)
        ext_dict = OrderedMultiDict([
            (CGAExtension.Exp_FFFF,
             cgadata.UnknownExtension(type=CGAExtension.Exp_FFFF, length=4, data=b'zz')),
        ])
        self.assertEqual(proto._make_cga_extensions(ext_dict)[0][0].data, b'zz')

    def test_mh_callable_registry_data_model_and_property_edges(self) -> None:
        from pcapkit.const.mh.auth_subtype import AuthSubtype
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.lla_code import LLACode
        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.status_code import StatusCode
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.corekit.cga import data as cgadata
        from pcapkit.corekit.cga import schema as cgaschema
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.corekit.ntp_timestamp import NTPTimestamp
        from pcapkit.protocols.internet.mh import data
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh import schema

        proto = object.__new__(MH)
        proto._extf = False
        proto._info = DummyDict(length=16)
        proto._data = b'\x00' * 16
        proto.__cached__ = {}
        proto._next = 'payload'
        proto._protos = ['UDP']

        self.assertEqual(proto.payload, 'payload')
        self.assertEqual(proto.protocol, 'UDP')
        self.assertEqual(proto.protochain, ['UDP'])

        with mock.patch.object(Internet, '__post_init__', return_value=None) as post_init:
            post_proto = object.__new__(MH)
            post_proto.__post_init__(extension=True, custom=True)
        self.assertTrue(post_proto._extf)
        post_init.assert_called_once()

        custom_packet = Packet.get(250)
        custom_option = Option.get(250)
        custom_extension = CGAExtension.get(0xfffc)
        message_map = MH.__dict__['__message__']
        option_map = MH.__dict__['__option__']
        extension_map = MH.__dict__['__extension__']
        original_message = message_map.get(custom_packet)
        original_option = option_map.get(custom_option)
        original_extension = extension_map.get(custom_extension)

        def parse_message(packet: SimpleNamespace, *, header: SimpleNamespace) -> SimpleNamespace:
            return SimpleNamespace(type=header.type, length=6, data=packet.data)

        def make_message(message: data.MH | None = None, *, value: bytes = b'') -> bytes:
            return message.data if message is not None else value

        def parse_option(packet: SimpleNamespace, *, options: OrderedMultiDict) -> data.UnassignedOption:
            return data.UnassignedOption(type=packet.type, length=len(packet.data), data=packet.data)

        def make_option(code: Option, option: data.UnassignedOption | None = None, *,
                        value: bytes = b'') -> schema.UnassignedOption:
            if option is not None:
                value = option.data
            return schema.UnassignedOption(type=code, length=len(value), data=value)

        def parse_extension(packet: cgaschema.UnknownExtension, *,
                            extensions: OrderedMultiDict) -> cgadata.UnknownExtension:
            return cgadata.UnknownExtension(type=packet.type, length=packet.length, data=packet.data)

        def make_extension(code: CGAExtension, extension: cgadata.UnknownExtension | None = None, *,
                           value: bytes = b'') -> cgaschema.UnknownExtension:
            if extension is not None:
                value = extension.data
            return cgaschema.UnknownExtension(type=code, length=len(value), data=value)

        try:
            with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warn:
                MH.register_message(custom_packet, (parse_message, make_message))
                MH.register_option(custom_option, (parse_option, make_option))
                MH.register_extension(custom_extension, (parse_extension, make_extension))
            warn.assert_not_called()

            proto.__header__ = SimpleNamespace(
                next=TransType.UDP,
                type=custom_packet,
                data=SimpleNamespace(data=b'read'),
            )
            self.assertEqual(proto.read(extension=True).data, b'read')
            # this constructor returns raw bytes, and 6 + 4 octets is 6 short of
            # 16, so the body is padded to align the header; without the fix it
            # emits 10 octets while declaring 8
            self.assertEqual(proto.make(type=custom_packet, data={'value': b'dict'}).data,
                             b'dict' + b'\x00' * 6)
            unknown_message = data.UnknownMessage(
                next=TransType.UDP,
                length=2,
                type=custom_packet,
                reserved=0,
                chksum=b'',
                data=b'model',
            )
            # likewise raw bytes out of the constructor: 6 + 5 octets is 5 short of
            # 16, so the body is padded rather than the header misdeclared
            self.assertEqual(proto.make(type=custom_packet, data=unknown_message).data,
                             b'model' + b'\x00' * 5)

            parsed_options = proto._read_mh_options([
                SimpleNamespace(type=custom_option, data=b'opt'),
            ])
            self.assertEqual(parsed_options[custom_option].data, b'opt')
            self.assertEqual(proto._make_mh_options([
                (custom_option, {'value': b'list'}),
            ])[0].data, b'list')
            option_dict = OrderedMultiDict([
                (custom_option, data.UnassignedOption(type=custom_option, length=4, data=b'dict')),
            ])
            self.assertEqual(proto._make_mh_options(option_dict)[0].data, b'dict')

            parsed_extensions = proto._read_cga_extensions([
                cgaschema.UnknownExtension(type=custom_extension, length=3, data=b'ext'),
            ])
            self.assertEqual(parsed_extensions[custom_extension].data, b'ext')
            self.assertEqual(proto._make_cga_extensions([
                (custom_extension, {'value': b'list'}),
            ])[0][0].data, b'list')
            extension_dict = OrderedMultiDict([
                (custom_extension, cgadata.UnknownExtension(type=custom_extension, length=4, data=b'dict')),
            ])
            self.assertEqual(proto._make_cga_extensions(extension_dict)[0][0].data, b'dict')

            cga_data = cgadata.CGAParameter(
                modifier=0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08,
                prefix=1,
                collision_count=1,
                public_key=b'\x01\x01x',
                extensions=[],
            )
            cga_schema = cgaschema.CGAParameter(
                modifier=0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08,
                prefix=1,
                collision_count=1,
                public_key=b'\x01\x01y',
                extensions=[],
            )
            cga_schema_missing_test = cgaschema.CGAParameter(
                modifier=0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08,
                prefix=1,
                collision_count=1,
                public_key=b'\x01\x01z',
                extensions=[],
            )
            cga_option = data.CGAParametersOption(
                type=Option.CGA_Parameters,
                length=28,
                parameters=(cga_data,),
            )
            self.assertEqual(proto._make_opt_cga_param(Option.CGA_Parameters).parameters, [])
            self.assertGreater(proto._make_opt_cga_param(Option.CGA_Parameters, cga_option).length, 0)
            self.assertGreater(proto._make_opt_cga_param(
                Option.CGA_Parameters,
                parameters=[cga_schema],
            ).length, 0)
            given = dict(cga_schema_missing_test)
            made = proto._make_opt_cga_param(Option.CGA_Parameters, parameters=[cga_schema_missing_test])
            self.assertEqual(made.parameters[0].public_key_test, {'len': 1})
            self.assertEqual(made.length, 25 + 3)
            self.assertNotIn('public_key_test', cga_schema_missing_test)
            self.assertEqual(dict(cga_schema_missing_test), given)

            # NOTE: The data model's ``length`` is the whole option, the schema's its
            # ``Option Length``: a 4-octet ``PadN`` has ``Option Length`` 2.
            remade = proto._make_opt_pad(
                Option.Pad1,
                data.PadOption(type=Option.PadN, length=4, data=b'\x00\x00'),
            )
            self.assertEqual(remade.length, 2)
            self.assertEqual(len(remade.pack()), 4)
            self.assertEqual(str(proto._make_opt_aca(
                Option.Alternate_Care_of_Address,
                data.AlternateCareofAddressOption(type=Option.Alternate_Care_of_Address,
                                                  length=16,
                                                  address=ip_address('2001:db8::4')),
            ).address), '2001:db8::4')
            self.assertEqual(proto._make_opt_ni(
                Option.Nonce_Indices,
                data.NonceIndicesOption(type=Option.Nonce_Indices, length=4,
                                        home=7, careof=8),
            ).home, 7)
            self.assertEqual(proto._make_opt_bad(
                Option.Authorization_Data,
                data.AuthorizationDataOption(type=Option.Authorization_Data,
                                             length=8, data=b'12345678'),
            ).data, b'12345678')
            self.assertEqual(proto._make_opt_mnp(
                Option.Mobile_Network_Prefix_Option,
                data.MobileNetworkPrefixOption(type=Option.Mobile_Network_Prefix_Option,
                                               length=18, reserved=b'\x00', prefix_length=64,
                                               prefix=ip_address('2001:db8:1::')),
            ).prefix_length, 64)
            self.assertEqual(proto._make_opt_lla(
                Option.Mobility_Header_Link_Layer_Address_option,
                data.LinkLayerAddressOption(type=Option.Mobility_Header_Link_Layer_Address_option,
                                            length=7, code=LLACode.MN, lla=b'abcdef'),
            ).lla, b'abcdef')
            self.assertEqual(proto._make_opt_mn_id(
                Option.MN_ID_OPTION_TYPE,
                data.MNIDOption(type=Option.MN_ID_OPTION_TYPE,
                                length=17,
                                subtype=MNIDSubtype.IPv6_Address,
                                identifier=ip_address('2001:db8::5')),
            ).length, 17)
            self.assertEqual(proto._make_opt_auth(
                Option.AUTH_OPTION_TYPE,
                data.AuthOption(type=Option.AUTH_OPTION_TYPE,
                                length=7,
                                subtype=AuthSubtype.MN_HA,
                                spi=9,
                                data=b'ab'),
            ).spi, 9)
            self.assertEqual(proto._make_opt_mesg_id(
                Option.MESG_ID_OPTION_TYPE,
                data.MesgIDOption(type=Option.MESG_ID_OPTION_TYPE,
                                  length=8,
                                  timestamp=datetime.datetime(2026, 1, 1,
                                                              tzinfo=datetime.timezone.utc),
                                  ntp_timestamp=NTPTimestamp(seconds=1, fraction=2)),
            ).fraction, 2)
            self.assertEqual(proto._make_opt_signature(
                Option.Signature,
                data.SignatureOption(type=Option.Signature, length=3, signature=b'sig'),
            ).signature, b'sig')
            self.assertEqual(proto._make_opt_phkt(
                Option.Permanent_Home_Keygen_Token,
                data.PermanentHomeKeygenTokenOption(type=Option.Permanent_Home_Keygen_Token,
                                                    length=3, token=b'tok'),
            ).token, b'tok')
            self.assertEqual(proto._make_opt_ct(
                Option.Care_of_Test,
                data.CareofTestOption(type=Option.Care_of_Test, length=8, token=b'12345678'),
            ).token, b'12345678')

            self.assertEqual(proto._make_msg_ba(
                data.BindingAcknowledgementMessage(
                    next=TransType.UDP,
                    length=12,
                    type=Packet.Binding_Acknowledgement,
                    reserved=0,
                    chksum=b'',
                    status=StatusCode.Reason_unspecified,
                    key_mngt=True,
                    mobile_router=False,
                    proxy_reg=False,
                    tlv_format=False,
                    bulk_binding=False,
                    multicast=False,
                    dmm=False,
                    flags_reserved=0,
                    seq=1,
                    lifetime=datetime.timedelta(seconds=8),
                    options=OrderedMultiDict(),
                ),
            ).seq, 1)
        finally:
            if original_message is None:
                message_map.pop(custom_packet, None)
            else:
                message_map[custom_packet] = original_message
            if original_option is None:
                option_map.pop(custom_option, None)
            else:
                option_map[custom_option] = original_option
            if original_extension is None:
                extension_map.pop(custom_extension, None)
            else:
                extension_map[custom_extension] = original_extension

    def test_mh_schema_selectors_and_option_post_process_branches(self) -> None:
        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh import schema

        message_field = schema.mh_data_selector({
            'type': Packet.Binding_Refresh_Request,
            'length': 1,
        })
        self.assertIs(message_field.schema, schema.BindingRefreshRequestMessage)
        self.assertEqual(message_field.length, 10)

        nai_field = schema.mn_id_selector({'subtype': MNIDSubtype.NAI, 'length': 4})
        self.assertEqual(type(nai_field).__name__, 'StringField')
        self.assertEqual(nai_field.length, 3)
        ip_field = schema.mn_id_selector({'subtype': MNIDSubtype.IPv6_Address, 'length': 17})
        self.assertEqual(type(ip_field).__name__, 'IPv6AddressField')
        raw_field = schema.mn_id_selector({'subtype': MNIDSubtype.IMSI, 'length': 4})
        self.assertEqual(type(raw_field).__name__, 'BytesField')
        self.assertEqual(raw_field.length, 3)

        pad1 = schema.PadOption(type=Option.Pad1, length=99)
        self.assertEqual(pad1.post_process({}).length, 0)
        padn = schema.PadOption(type=Option.PadN, length=3)
        self.assertEqual(padn.post_process({}).length, 3)

        mesg_id = schema.MesgIDOption(
            type=Option.MESG_ID_OPTION_TYPE,
            length=8,
            seconds=2_208_988_800,
            fraction=0,
        )
        mesg_id.post_process({})
        self.assertEqual(mesg_id.timestamp, datetime.datetime.fromtimestamp(
            0,
            tz=datetime.timezone.utc,
        ))

    def test_mh_fmipv6_message_readers_and_constructors(self) -> None:
        from pcapkit.const.mh.handover_ack_status import HandoverACKStatus
        from pcapkit.const.mh.handover_initiate_status import HandoverInitiateStatus
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH, FastBindingAcknowledgmentStatus

        proto = object.__new__(MH)
        proto._read_mh_options = mock.Mock(return_value='opts')
        proto._make_mh_options = mock.Mock(return_value=['made'])

        def header(type_: Packet) -> SimpleNamespace:
            return SimpleNamespace(next=TransType.UDP, length=5, type=type_, reserved=0, chksum=b'\x12\x34')

        # RFC 5568, section 6.2.2 -- the FBU message *layout* is identical to
        # the RFC 6275 BU, but its Lifetime field is separately defined as
        # "the requested time in seconds", unlike the BU/BA lifetime's units
        # of 4 seconds, so it is read unscaled (c.f. #493).
        fbu = proto._read_msg_fbu(SimpleNamespace(seq=0x1234,
                                                 flags={'A': 1, 'H': 1, 'L': 0, 'K': 1, 'reserved': 0},
                                                 lifetime=10, options=[]),
                                  header=header(Packet.Fast_Binding_Update))
        self.assertEqual(fbu.seq, 0x1234)
        self.assertTrue(fbu.ack)
        self.assertTrue(fbu.home)
        self.assertFalse(fbu.lla_compat)
        self.assertTrue(fbu.key_mngt)
        self.assertEqual(fbu.lifetime, datetime.timedelta(seconds=10))
        self.assertEqual(fbu.options, 'opts')

        # RFC 5568, section 6.2.3 -- status 1 is "FBU accepted but NCoA is invalid",
        # which is *not* what StatusCode(1) means, hence the module-local enum.
        # The Lifetime here is likewise "the granted lifetime ... in seconds"
        # (c.f. #493), so it too is read unscaled.
        fback = proto._read_msg_fback(SimpleNamespace(status=1, flags={'K': 1, 'reserved': 0}, seq=0x1234,
                                                     lifetime=10, options=[]),
                                     header=header(Packet.Fast_Binding_Acknowledgment))
        self.assertEqual(fback.status, 1)
        self.assertIs(fback.status,
                      FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted_but_NCoA_is_invalid)
        self.assertNotIsInstance(fback.status, type(HandoverACKStatus.Administratively_prohibited))
        self.assertTrue(fback.key_mngt)
        self.assertEqual(fback.seq, 0x1234)
        self.assertEqual(fback.lifetime, datetime.timedelta(seconds=10))

        # RFC 4068, section 6.3.3 -- two reserved octets, then mobility options.
        fna = proto._read_msg_fna(SimpleNamespace(reserved=b'\x00\x00', options=[]),
                                  header=header(Packet.Fast_Neighbor_Advertisement))
        self.assertEqual(fna.options, 'opts')
        self.assertEqual(fna.type, Packet.Fast_Neighbor_Advertisement)

        # RFC 5096, section 3 -- opaque message data, no fields of its own.
        emh = proto._read_msg_emh(SimpleNamespace(data=b'\xde\xad\xbe\xef'),
                                  header=header(Packet.Experimental_Mobility_Header))
        self.assertEqual(emh.data, b'\xde\xad\xbe\xef')

        # RFC 5568, section 6.2.1.1 and RFC 5949, section 6.1.1.
        hi = proto._read_msg_hi(SimpleNamespace(
            seq=0x0102,
            flags={'S': 1, 'U': 0, 'P': 1, 'F': 0, 'reserved': 0},
            code=HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA,
            options=[],
        ), header=header(Packet.Handover_Initiate_Message))
        self.assertEqual(hi.seq, 0x0102)
        self.assertTrue(hi.assign)
        self.assertFalse(hi.buffer)
        self.assertTrue(hi.proxy)
        self.assertFalse(hi.forward)
        self.assertEqual(hi.code, HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA)

        # RFC 5568, section 6.2.1.2 and RFC 5949, section 6.1.2.
        hack = proto._read_msg_hack(SimpleNamespace(
            seq=0x0102,
            flags={'U': 1, 'P': 0, 'F': 1, 'reserved': 0},
            code=HandoverACKStatus.Handover_Accepted_NCoA_assigned,
            options=[],
        ), header=header(Packet.Handover_Acknowledge_Message))
        self.assertEqual(hack.seq, 0x0102)
        self.assertTrue(hack.buffer)
        self.assertFalse(hack.proxy)
        self.assertTrue(hack.forward)
        self.assertEqual(hack.code, HandoverACKStatus.Handover_Accepted_NCoA_assigned)

        # constructors, both from keyword arguments and from a data model
        made_fbu = proto._make_msg_fbu(None, seq=7, ack=True, home=True, key_mngt=True,
                                       lifetime=datetime.timedelta(seconds=40), options=[])
        self.assertEqual(made_fbu.seq, 7)
        self.assertEqual(made_fbu.lifetime, 40)
        self.assertEqual(made_fbu.flags, {'A': True, 'H': True, 'L': False, 'K': True, 'reserved': 0})
        self.assertEqual(proto._make_msg_fbu(SimpleNamespace(
            seq=8, ack=False, home=True, lla_compat=True, key_mngt=False, flags_reserved=0,
            lifetime=datetime.timedelta(seconds=8), options=[],
        )).seq, 8)

        made_fback = proto._make_msg_fback(None, status=131, key_mngt=True, seq=9, lifetime=40,
                                           options=[])
        self.assertEqual(made_fback.status, 131)
        self.assertEqual(made_fback.lifetime, 40)
        self.assertEqual(proto._make_msg_fback(
            None, status=FastBindingAcknowledgmentStatus.Insufficient_resources, options=[],
        ).status, 130)
        # A name is resolved by the caller first, the maker refusing one (#2594).
        self.assertEqual(proto._make_msg_fback(
            None, options=[], status=MH.resolve_index('Administratively_prohibited',
                                                      namespace=FastBindingAcknowledgmentStatus),
        ).status, 129)
        self.assertEqual(proto._make_msg_fback(SimpleNamespace(
            status=FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted_but_NCoA_is_invalid,
            key_mngt=False, flags_reserved=0, seq=10, lifetime=datetime.timedelta(seconds=8), options=[],
        )).seq, 10)

        self.assertEqual(proto._make_msg_fna(None, options=[]).options, ['made'])
        self.assertEqual(proto._make_msg_fna(SimpleNamespace(options=[])).options, ['made'])

        self.assertEqual(proto._make_msg_emh(None).data, b'\x00\x00')
        self.assertEqual(proto._make_msg_emh(None, data=b'raw').data, b'raw')
        self.assertEqual(proto._make_msg_emh(SimpleNamespace(data=b'model')).data, b'model')

        made_hi = proto._make_msg_hi(None, seq=11, assign=True, buffer=False, proxy=True,
                                     forward=False, code=1, options=[])
        self.assertEqual(made_hi.seq, 11)
        self.assertEqual(made_hi.code, HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA)
        self.assertEqual(made_hi.flags, {'S': True, 'U': False, 'P': True, 'F': False, 'reserved': 0})
        self.assertEqual(proto._make_msg_hi(SimpleNamespace(
            seq=12, assign=False, buffer=True, proxy=False, forward=True, flags_reserved=0,
            code=HandoverInitiateStatus.All_available_context_transferred, options=[],
        )).seq, 12)

        made_hack = proto._make_msg_hack(None, seq=13, buffer=True, proxy=False, forward=True,
                                         code=130, options=[])
        self.assertEqual(made_hack.seq, 13)
        self.assertEqual(made_hack.code, HandoverACKStatus.Insufficient_resources)
        self.assertEqual(made_hack.flags, {'U': True, 'P': False, 'F': True, 'reserved': 0})
        self.assertEqual(proto._make_msg_hack(SimpleNamespace(
            seq=14, buffer=False, proxy=True, forward=False, flags_reserved=0,
            code=HandoverACKStatus.Handover_Accepted_use_PCoA, options=[],
        )).seq, 14)

    def test_mh_fbu_fback_lifetime_is_plain_seconds_unlike_bu_ba(self) -> None:
        """FBU/FBack ``Lifetime`` is in seconds, not the BU/BA's 4-second units.

        :rfc:`5568#section-6.2.2` states that the FBU message is *identical* to
        the Mobile IPv6 Binding Update (BU) -- but only in **layout**. The same
        section, two paragraphs on, defines the FBU Lifetime as "the requested
        time in seconds", and :rfc:`5568#section-6.2.3` likewise defines the
        FBack Lifetime as "the granted lifetime ... in seconds". Neither
        mentions a 4-second unit at all -- unlike :rfc:`6275#section-6.1.7`,
        which spells it out for the BU/BA Lifetime it actually applies to
        (c.f. #493).

        The BU/BA cases here are the control: they show the ``* 4`` / ``/ 4``
        scaling this module uses elsewhere applies there, so the FBU/FBack
        assertions below pin those two messages' own units rather than a
        module-wide convention.
        """
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.status_code import StatusCode
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        proto._read_mh_options = mock.Mock(return_value='opts')
        proto._make_mh_options = mock.Mock(return_value=['made'])

        def header(type_: Packet) -> SimpleNamespace:
            return SimpleNamespace(next=None, length=2, type=type_, reserved=0, chksum=b'\x12\x34')

        accepted = StatusCode.Binding_Update_accepted_Proxy_Binding_Update_accepted

        # -- read side: wire lifetime=100 --

        fbu = proto._read_msg_fbu(SimpleNamespace(
            seq=1, flags={'A': 1, 'H': 1, 'L': 0, 'K': 0, 'reserved': 0}, lifetime=100, options=[],
        ), header=header(Packet.Fast_Binding_Update))
        self.assertEqual(fbu.lifetime, datetime.timedelta(seconds=100))

        fback = proto._read_msg_fback(SimpleNamespace(
            status=0, flags={'K': 0, 'reserved': 0}, seq=1, lifetime=100, options=[],
        ), header=header(Packet.Fast_Binding_Acknowledgment))
        self.assertEqual(fback.lifetime, datetime.timedelta(seconds=100))

        # control: BU/BA scale by 4 on read.
        bu = proto._read_msg_bu(SimpleNamespace(
            seq=1, flags={'A': 1, 'H': 1, 'L': 0, 'K': 0, 'M': 0, 'R': 0, 'P': 0, 'F': 0,
                          'T': 0, 'B': 0, 'S': 0, 'D': 0, 'reserved': 0},
            lifetime=100, options=[],
        ), header=header(Packet.Binding_Update))
        self.assertEqual(bu.lifetime, datetime.timedelta(seconds=400))

        ba = proto._read_msg_ba(SimpleNamespace(
            status=accepted, flags={'K': 0, 'R': 0, 'P': 0, 'T': 0, 'B': 0, 'S': 0, 'D': 0,
                                    'reserved': 0},
            seq=1, lifetime=100, options=[],
        ), header=header(Packet.Binding_Acknowledgement))
        self.assertEqual(ba.lifetime, datetime.timedelta(seconds=400))

        # -- make side: caller lifetime=100 seconds --

        made_fbu = proto._make_msg_fbu(None, seq=1, lifetime=datetime.timedelta(seconds=100),
                                       options=[])
        self.assertEqual(made_fbu.lifetime, 100)

        made_fback = proto._make_msg_fback(None, status=0, seq=1,
                                           lifetime=datetime.timedelta(seconds=100),
                                           options=[])
        self.assertEqual(made_fback.lifetime, 100)

        # control: BU/BA divide by 4 on make.
        made_bu = proto._make_msg_bu(None, seq=1, lifetime=datetime.timedelta(seconds=400),
                                     options=[])
        self.assertEqual(made_bu.lifetime, 100)

        made_ba = proto._make_msg_ba(None, status=accepted, seq=1,
                                     lifetime=datetime.timedelta(seconds=400), options=[])
        self.assertEqual(made_ba.lifetime, 100)

    def test_mh_fmipv6_option_readers_constructors_and_guards(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.mh import data
        from pcapkit.protocols.internet.mh.protocol import MH, IPv6AddressPrefixCode
        from pcapkit.protocols.internet.mh import schema
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = object.__new__(MH)
        options = OrderedMultiDict()

        # RFC 5096, section 4 -- opaque experimental data.
        exp = proto._read_opt_exp(
            schema.ExperimentalMobilityOption(type=Option.Experimental_Mobility_Option,
                                              length=6, data=b'\x01\x02\x03\x04\x05\x06'),
            options=options,
        )
        self.assertEqual(exp.data, b'\x01\x02\x03\x04\x05\x06')
        self.assertEqual(exp.length, 8)

        # RFC 5568, section 6.4.5 -- the option length counts the authenticator only,
        # so the reported total length is 6 bytes longer (2 header + 4 SPI).
        badf = proto._read_opt_badf(
            schema.BADFOption(type=Option.Binding_Authorization_Data_for_FMIPv6,
                              length=12, spi=0xdeadbeef, data=bytes(range(12))),
            options=options,
        )
        self.assertEqual(badf.spi, 0xdeadbeef)
        self.assertEqual(badf.data, bytes(range(12)))
        self.assertEqual(badf.length, 18)

        # RFC 5568, section 6.4.2 (type corrected to 34 by errata ID 1816).
        apfx = proto._read_opt_ipv6_ap(
            schema.IPv6AddressPrefixOption(type=Option.Mobility_Header_IPv6_Address_Prefix,
                                           length=18, code=4, prefix_length=64,
                                           address='2001:db8:2::'),
            options=options,
        )
        self.assertEqual(apfx.code, 4)
        self.assertIs(apfx.code, IPv6AddressPrefixCode.NAR_Prefix)
        self.assertEqual(apfx.prefix_length, 64)
        self.assertEqual(str(apfx.address), '2001:db8:2::')
        self.assertEqual(apfx.length, 20)

        # an authenticator of zero bytes cannot authenticate anything
        with self.assertRaises(ProtocolError):
            proto._read_opt_badf(schema.BADFOption(
                type=Option.Binding_Authorization_Data_for_FMIPv6,
                length=0, spi=1, data=b''), options=options)

        # the address/prefix option is a fixed 18 bytes of option data, a Length the
        # option list reports, so the reader reads one of 17 (#3259)
        self.assertEqual(proto._read_opt_ipv6_ap(schema.IPv6AddressPrefixOption(
            type=Option.Mobility_Header_IPv6_Address_Prefix,
            length=17, code=2, prefix_length=64, address='2001:db8:2::'),
            options=options).prefix_length, 64)

        # "The value ranges from 0 to 128", RFC 5568, section 6.4.2: a parse reads on (#3271)
        with self.assertWarnsRegex(ProtocolWarning, r'^MH: \[Opt 34\] Prefix Length: 129 exceeds 128$'):
            self.assertEqual(proto._read_opt_ipv6_ap(schema.IPv6AddressPrefixOption(
                type=Option.Mobility_Header_IPv6_Address_Prefix,
                length=18, code=2, prefix_length=129, address='2001:db8:2::'),
                options=options).prefix_length, 129)

        self.assertEqual(proto._make_opt_exp(Option.Experimental_Mobility_Option,
                                             data=b'\x01\x02').length, 2)
        self.assertEqual(proto._make_opt_exp(
            Option.Experimental_Mobility_Option,
            data.ExperimentalMobilityOption(type=Option.Experimental_Mobility_Option,
                                            length=4, data=b'\x03\x04'),
        ).data, b'\x03\x04')

        made_badf = proto._make_opt_badf(Option.Binding_Authorization_Data_for_FMIPv6,
                                         spi=0xdeadbeef, data=bytes(range(12)))
        self.assertEqual(made_badf.length, 12)
        self.assertEqual(made_badf.spi, 0xdeadbeef)
        self.assertEqual(proto._make_opt_badf(
            Option.Binding_Authorization_Data_for_FMIPv6,
            data.BADFOption(type=Option.Binding_Authorization_Data_for_FMIPv6,
                            length=18, spi=7, data=bytes(range(12))),
        ).spi, 7)
        with self.assertRaises(ProtocolError):
            proto._make_opt_badf(Option.Binding_Authorization_Data_for_FMIPv6, data=b'')

        made_apfx = proto._make_opt_ipv6_ap(Option.Mobility_Header_IPv6_Address_Prefix,
                                            code=1, prefix_length=128, address='2001:db8:1::2')
        self.assertEqual(made_apfx.length, 18)
        self.assertEqual(made_apfx.code, 1)
        self.assertEqual(proto._make_opt_ipv6_ap(
            Option.Mobility_Header_IPv6_Address_Prefix,
            code=IPv6AddressPrefixCode.NAR_IP_address,
        ).code, 3)
        self.assertEqual(proto._make_opt_ipv6_ap(
            Option.Mobility_Header_IPv6_Address_Prefix,
            code=MH.resolve_index('Old_Care_of_Address', namespace=IPv6AddressPrefixCode),
        ).code, 1)
        self.assertEqual(proto._make_opt_ipv6_ap(
            Option.Mobility_Header_IPv6_Address_Prefix,
            data.IPv6AddressPrefixOption(type=Option.Mobility_Header_IPv6_Address_Prefix,
                                         length=20, code=3, prefix_length=64,
                                         address=ip_address('2001:db8:3::')),
        ).code, 3)
        # a direct call makes it, and the reader refuses it on a construction (#3271)
        self.assertEqual(proto._make_opt_ipv6_ap(Option.Mobility_Header_IPv6_Address_Prefix,
                                                 prefix_length=129).prefix_length, 129)
        with self.assertRaises(ProtocolError):
            proto._make_opt_ipv6_ap(Option.Mobility_Header_IPv6_Address_Prefix,
                                    prefix_length=256)

    def test_mh_fmipv6_wire_format_matches_rfc(self) -> None:
        """Parse hand-written byte strings laid out straight from the RFC figures."""
        from pcapkit.const.mh.handover_ack_status import HandoverACKStatus
        from pcapkit.const.mh.handover_initiate_status import HandoverInitiateStatus
        from pcapkit.const.mh.lla_code import LLACode
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import (MH, FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode)

        def parse(hexstr: str) -> object:
            raw = bytes.fromhex(hexstr)
            self.assertEqual(len(raw) % 8, 0, 'mobility header must be 8-octet aligned')
            return MH(io.BytesIO(raw), len(raw), extension=True).info

        badf_type = Option.Binding_Authorization_Data_for_FMIPv6
        apfx_type = Option.Mobility_Header_IPv6_Address_Prefix
        acoa_type = Option.Alternate_Care_of_Address
        mhlla_type = Option.Mobility_Header_Link_Layer_Address_option

        with self.subTest('FBU, RFC 5568 section 6.2.2'):
            fbu = parse(
                '1105' '08' '00' '1234'                          # next, hdr len, type, resv, cksum
                '1234' 'd000' '000a'                             # seq, A|H|L|K + resv, lifetime
                '0310' '20010db8000100000000000000000002'         # alternate care-of address
                '150c' 'deadbeef' '000102030405060708090a0b'      # BADF: SPI + authenticator
            )
            self.assertEqual(fbu.next, TransType.UDP)
            self.assertEqual(fbu.type, Packet.Fast_Binding_Update)
            self.assertEqual(fbu.length, 48)
            self.assertEqual(fbu.seq, 0x1234)
            self.assertTrue(fbu.ack)
            self.assertTrue(fbu.home)
            self.assertFalse(fbu.lla_compat)
            self.assertTrue(fbu.key_mngt)
            # lifetime=0x000a=10 is read as 10 seconds, not units of 4 (c.f. #493)
            self.assertEqual(fbu.lifetime, datetime.timedelta(seconds=10))
            self.assertEqual(str(fbu.options[acoa_type].address), '2001:db8:1::2')
            self.assertEqual(fbu.options[badf_type].spi, 0xdeadbeef)
            self.assertEqual(fbu.options[badf_type].data, bytes(range(12)))
            self.assertEqual(fbu.options[badf_type].length, 18)

        with self.subTest('FBack, RFC 5568 section 6.2.3'):
            fback = parse(
                '1105' '09' '00' '1234'
                '01' '80' '1234' '000a'                          # status, K + resv, seq, lifetime
                '0310' '20010db8000100000000000000000002'
                '150c' '00000000' '000102030405060708090a0b'      # SPI 0: SEND-based handover key
            )
            self.assertEqual(fback.type, Packet.Fast_Binding_Acknowledgment)
            self.assertIs(
                fback.status,
                FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted_but_NCoA_is_invalid,
            )
            self.assertTrue(fback.key_mngt)
            self.assertEqual(fback.seq, 0x1234)
            # lifetime=0x000a=10 is read as 10 seconds, not units of 4 (c.f. #493)
            self.assertEqual(fback.lifetime, datetime.timedelta(seconds=10))
            self.assertEqual(fback.options[badf_type].spi, 0)

        with self.subTest('FNA, RFC 4068 section 6.3.3'):
            fna = parse(
                '1102' '0a' '00' '1234'
                '0000'                                            # reserved
                '0707' '02' '001122334455'                         # MH-LLA, code 2 = LLA of the MN
                '0105' '0000000000'                                # PadN
            )
            self.assertEqual(fna.type, Packet.Fast_Neighbor_Advertisement)
            self.assertEqual(fna.length, 24)
            self.assertEqual(fna.options[mhlla_type].code, LLACode.MN)
            self.assertEqual(fna.options[mhlla_type].lla, b'\x00\x11\x22\x33\x44\x55')
            self.assertEqual(fna.options[Option.PadN].length, 7)

        with self.subTest('Experimental Mobility Header, RFC 5096 section 3'):
            emh = parse('1101' '0b' '00' '1234' '00010203040506070809')
            self.assertEqual(emh.type, Packet.Experimental_Mobility_Header)
            self.assertEqual(emh.length, 16)
            self.assertEqual(emh.data, bytes(range(10)))

        with self.subTest('HI, RFC 5568 section 6.2.1.1 / RFC 5949 section 6.1.1'):
            hi = parse(
                '1104' '0e' '00' '1234'
                '0102' 'c0' '01'                                   # seq, S|U|P|F + resv, code
                '2212' '02' '40' '20010db8000200000000000000000000'  # addr/prefix: new CoA, /64
                '0108' '0000000000000000'                           # PadN
            )
            self.assertEqual(hi.type, Packet.Handover_Initiate_Message)
            self.assertEqual(hi.length, 40)
            self.assertEqual(hi.seq, 0x0102)
            self.assertTrue(hi.assign)
            self.assertTrue(hi.buffer)
            self.assertFalse(hi.proxy)
            self.assertFalse(hi.forward)
            self.assertEqual(hi.code, HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA)
            self.assertIs(hi.options[apfx_type].code, IPv6AddressPrefixCode.New_Care_of_Address)
            self.assertEqual(hi.options[apfx_type].prefix_length, 64)
            self.assertEqual(str(hi.options[apfx_type].address), '2001:db8:2::')
            self.assertEqual(hi.options[apfx_type].length, 20)

        with self.subTest('HAck, RFC 5568 section 6.2.1.2 / RFC 5949 section 6.1.2'):
            hack = parse(
                '1104' '0f' '00' '1234'
                '0102' 'a0' '02'                                   # seq, U|P|F + resv, code
                '2212' '02' '80' '20010db8000200000000000000000005'
                '0108' '0000000000000000'
            )
            self.assertEqual(hack.type, Packet.Handover_Acknowledge_Message)
            self.assertEqual(hack.seq, 0x0102)
            self.assertTrue(hack.buffer)
            self.assertFalse(hack.proxy)
            self.assertTrue(hack.forward)
            self.assertEqual(hack.code, HandoverACKStatus.Handover_Accepted_NCoA_assigned)
            self.assertEqual(hack.options[apfx_type].prefix_length, 128)
            self.assertEqual(str(hack.options[apfx_type].address), '2001:db8:2::5')

        with self.subTest('Experimental Mobility option, RFC 5096 section 4'):
            brr = parse('1101' '00' '00' '1234' '0000' '1206' '010203040506')
            exp = brr.options[Option.Experimental_Mobility_Option]
            self.assertEqual(exp.data, b'\x01\x02\x03\x04\x05\x06')
            self.assertEqual(exp.length, 8)

    def test_mh_fmipv6_round_trip_is_byte_identical(self) -> None:
        """``make`` then ``read`` then ``make`` again must reproduce the same bytes."""
        from pcapkit.const.mh.handover_ack_status import HandoverACKStatus
        from pcapkit.const.mh.handover_initiate_status import HandoverInitiateStatus
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import (MH, FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode)

        badf_type = Option.Binding_Authorization_Data_for_FMIPv6
        apfx_type = Option.Mobility_Header_IPv6_Address_Prefix
        acoa_type = Option.Alternate_Care_of_Address
        mhlla_type = Option.Mobility_Header_Link_Layer_Address_option
        exp_type = Option.Experimental_Mobility_Option

        # NOTE: Every case is 8-octet aligned and draws no padding option; padding
        # is ``test_mh_padding_option_data_model_round_trips``'s to cover.
        cases = [
            ('FBU', Packet.Fast_Binding_Update, {
                'seq': 0x1234, 'ack': True, 'home': True, 'lla_compat': False,
                'key_mngt': True, 'lifetime': 40,
                'options': [(acoa_type, {'address': '2001:db8:1::2'}),
                            (badf_type, {'spi': 0xdeadbeef, 'data': bytes(range(12))})],
            }, {'seq': 0x1234, 'ack': True, 'home': True, 'lla_compat': False,
                'key_mngt': True, 'lifetime': datetime.timedelta(seconds=40)}),
            # the status goes in as an enum member and must come back as one
            ('FBack', Packet.Fast_Binding_Acknowledgment, {
                'status': FastBindingAcknowledgmentStatus.Incorrect_interface_identifier_length,
                'key_mngt': True, 'seq': 0x1234, 'lifetime': 40,
                'options': [(acoa_type, {'address': '2001:db8:1::2'}),
                            (badf_type, {'spi': 0, 'data': bytes(range(12))})],
            }, {'status': FastBindingAcknowledgmentStatus.Incorrect_interface_identifier_length,
                'key_mngt': True, 'seq': 0x1234,
                'lifetime': datetime.timedelta(seconds=40)}),
            ('FNA', Packet.Fast_Neighbor_Advertisement, {
                'options': [(mhlla_type, {'address': b'\x00\x11\x22\x33\x44'})],
            }, {}),
            ('Experimental', Packet.Experimental_Mobility_Header, {
                'data': bytes(range(10)),
            }, {'data': bytes(range(10))}),
            ('HI', Packet.Handover_Initiate_Message, {
                'seq': 0x0102, 'assign': True, 'buffer': True, 'proxy': False,
                'forward': False,
                'code': HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA,
                'options': [(apfx_type, {'code': IPv6AddressPrefixCode.New_Care_of_Address,
                                         'prefix_length': 64,
                                         'address': '2001:db8:2::'}),
                            (mhlla_type, {'address': b'\x00\x11\x22\x33\x44\x55\x66'})],
            }, {'seq': 0x0102, 'assign': True, 'buffer': True, 'proxy': False,
                'forward': False,
                'code': HandoverInitiateStatus.FBU_whose_source_IP_address_is_not_PCoA}),
            ('HAck', Packet.Handover_Acknowledge_Message, {
                'seq': 0x0102, 'buffer': True, 'proxy': False, 'forward': True,
                'code': HandoverACKStatus.Handover_Accepted_NCoA_assigned,
                'options': [(apfx_type, {'code': 2, 'prefix_length': 128,
                                         'address': '2001:db8:2::5'}),
                            (mhlla_type, {'address': b'\x00\x11\x22\x33\x44\x55\x66'})],
            }, {'seq': 0x0102, 'buffer': True, 'proxy': False, 'forward': True,
                'code': HandoverACKStatus.Handover_Accepted_NCoA_assigned}),
            ('Experimental option', Packet.Binding_Refresh_Request, {
                'options': [(exp_type, {'data': b'\x01\x02\x03\x04\x05\x06'})],
            }, {}),
        ]

        for name, packet_type, payload, expected in cases:
            with self.subTest(name):
                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34',
                                           type=packet_type, data=payload))
                self.assertEqual(len(raw) % 8, 0)

                parsed = MH(io.BytesIO(raw), len(raw), extension=True).info
                self.assertEqual(parsed.type, packet_type)
                self.assertEqual(parsed.length, len(raw))
                for field, value in expected.items():
                    self.assertEqual(getattr(parsed, field), value, field)

                rebuilt = bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                               checksum=parsed.chksum, data=parsed))
                self.assertEqual(rebuilt, raw)

        with self.subTest('FBack, unassigned status raises on construction'):
            # A status value RFC 5568 leaves unassigned is not one of the
            # ``cases`` above. Constructing from ``data=`` builds the wire bytes
            # and then reads them straight back to populate ``.info`` -- that
            # read-back is where a minting enum would produce ``Unassigned_77``.
            # Per the owner's ruling on GitHub issue #877 (see
            # ``test_mh_rfc5568_local_enums_cover_unregistered_value_sets``),
            # the closed :class:`FastBindingAcknowledgmentStatus` mints none, and
            # the read-back of a construction refuses the code (#3238).
            from pcapkit.utilities.exceptions import ProtocolError

            with self.assertRaisesRegex(ProtocolError, '77 is no FastBindingAcknowledgmentStatus'):
                MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34',
                               type=Packet.Fast_Binding_Acknowledgment,
                               data={'status': 77, 'key_mngt': False, 'seq': 1, 'lifetime': 4,
                                     'options': [(acoa_type, {'address': '2001:db8:1::3'}),
                                                 (badf_type, {'spi': 1, 'data': bytes(range(12))})]})

    def test_mh_rfc5568_local_enums_cover_unregistered_value_sets(self) -> None:
        """:rfc:`5568` defines two value sets inline, with no IANA registry.

        Both are therefore enumerated in :mod:`pcapkit.protocols.internet.mh.protocol`
        itself rather than in :mod:`pcapkit.const.mh`. Per the owner's ruling
        on GitHub issue #877, both stay **closed**: a value the RFC leaves
        unassigned is not minted an ``Unassigned_N`` placeholder member (GitHub
        issue #880) -- a minting path bypasses ``_missing_``'s own
        ``0 <= value <= 255`` guard and, for an unknown *name*, aliases a second
        unknown key onto the first at a shared ``-1`` sentinel. So an unassigned
        code does not grow the class; the MH parse reads it on as an ``int`` and
        warns (#3238) -- see ``test_mh_local_enums_stay_closed_and_do_not_alias`` for
        the other two RFC-inline enums.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.status_code import StatusCode
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import (MH, FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode)
        from pcapkit.utilities.exceptions import EnumValueError

        apfx_type = Option.Mobility_Header_IPv6_Address_Prefix
        badf_type = Option.Binding_Authorization_Data_for_FMIPv6
        acoa_type = Option.Alternate_Care_of_Address
        mhlla_type = Option.Mobility_Header_Link_Layer_Address_option

        # The membership assertions come first, before any lookup that raises
        # gets a chance to run: ``_missing_`` is closed, but pinning the
        # declared set up front keeps this test honest about exactly what is
        # -- and is not -- a member, independent of the raise behaviour below.
        with self.subTest('FBack status members, RFC 5568 section 6.2.3'):
            self.assertEqual(
                {int(member): member.name for member in FastBindingAcknowledgmentStatus},
                {0: 'Fast_Binding_Update_accepted',
                 1: 'Fast_Binding_Update_accepted_but_NCoA_is_invalid',
                 128: 'Reason_unspecified',
                 129: 'Administratively_prohibited',
                 130: 'Insufficient_resources',
                 131: 'Incorrect_interface_identifier_length'},
            )

        with self.subTest('address/prefix option code members, RFC 5568 section 6.4.2'):
            self.assertEqual(
                {int(member): member.name for member in IPv6AddressPrefixCode},
                {1: 'Old_Care_of_Address', 2: 'New_Care_of_Address',
                 3: 'NAR_IP_address', 4: 'NAR_Prefix'},
            )

        with self.subTest('the collision that rules out reusing StatusCode'):
            # RFC 6275 means something else by both of these, which is why the
            # registry enumeration cannot stand in for the RFC 5568 one.
            self.assertEqual(StatusCode.Accepted_but_prefix_discovery_necessary, 1)
            self.assertEqual(StatusCode.Home_registration_not_supported, 131)
            self.assertNotIsInstance(FastBindingAcknowledgmentStatus(1), StatusCode)
            self.assertNotIsInstance(FastBindingAcknowledgmentStatus(131), StatusCode)

        def fback(status: int) -> object:
            raw = bytes.fromhex(
                '1105' '09' '00' '1234'
                f'{status:02x}' '80' '1234' '000a'
                '0310' '20010db8000100000000000000000002'
                '150c' '00000000' '000102030405060708090a0b'
            )
            return MH(io.BytesIO(raw), len(raw), extension=True).info

        def handover_initiate(code: int) -> object:
            raw = bytes.fromhex(
                '1104' '0e' '00' '1234'
                '0102' 'c0' '01'
                '2212' f'{code:02x}' '40' '20010db8000200000000000000000000'
                '0108' '0000000000000000'
            )
            return MH(io.BytesIO(raw), len(raw), extension=True).info

        with self.subTest('assigned values parse to the right member'):
            for wire, member in [
                (0, FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted),
                (1, FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted_but_NCoA_is_invalid),
                (128, FastBindingAcknowledgmentStatus.Reason_unspecified),
                (129, FastBindingAcknowledgmentStatus.Administratively_prohibited),
                (130, FastBindingAcknowledgmentStatus.Insufficient_resources),
                (131, FastBindingAcknowledgmentStatus.Incorrect_interface_identifier_length),
            ]:
                self.assertIs(fback(wire).status, member, wire)

            for wire, member in [
                (1, IPv6AddressPrefixCode.Old_Care_of_Address),
                (2, IPv6AddressPrefixCode.New_Care_of_Address),
                (3, IPv6AddressPrefixCode.NAR_IP_address),
                (4, IPv6AddressPrefixCode.NAR_Prefix),
            ]:
                self.assertIs(handover_initiate(wire).options[apfx_type].code, member, wire)

        with self.subTest('unassigned values read on as an int instead of minting'):
            from pcapkit.utilities.warnings import ProtocolWarning

            sizes = len(list(FastBindingAcknowledgmentStatus)), len(list(IPv6AddressPrefixCode))
            # 2..127 is the unassigned half of the "accepted" range, 132..255 of
            # the "rejected" one; both read on with a warning (#3238).
            for wire in (2, 77, 127, 132, 255):
                with self.assertWarnsRegex(ProtocolWarning, f': {wire} is no FastBindingAcknowledgmentStatus'):
                    status = fback(wire).status
                self.assertEqual((type(status), status), (int, wire))

            # RFC 5568 assigns 1 through 4 only, so 0 and 5..255 are unassigned.
            for wire in (0, 5, 200, 255):
                with self.assertWarnsRegex(ProtocolWarning, f': {wire} is no IPv6AddressPrefixCode'):
                    code = handover_initiate(wire).options[apfx_type].code
                self.assertEqual((type(code), code), (int, wire))
            self.assertEqual((len(list(FastBindingAcknowledgmentStatus)), len(list(IPv6AddressPrefixCode))),
                             sizes)

        with self.subTest('out-of-octet values are rejected'):
            for enum_cls in (FastBindingAcknowledgmentStatus, IPv6AddressPrefixCode):
                for value in (-1, 256):
                    with self.assertRaises(EnumValueError):
                        enum_cls(value)

        with self.subTest('get() resolves string and integer lookups without minting'):
            # An unknown *name* is ``EnumKeyError`` (GitHub issue #923), not
            # ``EnumValueError``, so a name miss and a value miss do not report
            # identically: stdlib ``E['nosuch']`` raises ``KeyError``, so the
            # name half is ``KeyError``-derived and only ``_missing_``'s value
            # half is ``ValueError``-derived.
            from pcapkit.utilities.exceptions import EnumKeyError

            self.assertIs(FastBindingAcknowledgmentStatus.get(130),
                          FastBindingAcknowledgmentStatus.Insufficient_resources)
            self.assertIs(FastBindingAcknowledgmentStatus.get('Reason_unspecified'),
                          FastBindingAcknowledgmentStatus.Reason_unspecified)
            with self.assertRaises(EnumKeyError) as caught:
                FastBindingAcknowledgmentStatus.get('Vendor_specific')
            self.assertIsInstance(caught.exception, KeyError)
            self.assertNotIsInstance(caught.exception, ValueError)
            self.assertIn('Vendor_specific', str(caught.exception))
            self.assertIs(IPv6AddressPrefixCode.get(4), IPv6AddressPrefixCode.NAR_Prefix)
            self.assertIs(IPv6AddressPrefixCode.get('New_Care_of_Address'),
                          IPv6AddressPrefixCode.New_Care_of_Address)
            with self.assertRaises(EnumKeyError) as caught:
                IPv6AddressPrefixCode.get('Vendor_specific')
            self.assertIsInstance(caught.exception, KeyError)
            self.assertNotIsInstance(caught.exception, ValueError)

        with self.subTest('make round trips both enums byte-identically'):
            for status, code in [
                (FastBindingAcknowledgmentStatus.Insufficient_resources,
                 IPv6AddressPrefixCode.NAR_Prefix),
                (FastBindingAcknowledgmentStatus.Fast_Binding_Update_accepted_but_NCoA_is_invalid,
                 IPv6AddressPrefixCode.Old_Care_of_Address),
            ]:
                fback_raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34',
                                                 type=Packet.Fast_Binding_Acknowledgment,
                                                 data={'status': status, 'key_mngt': True, 'seq': 0x1234,
                                                       'lifetime': 40,
                                                       'options': [
                                                           (acoa_type, {'address': '2001:db8:1::2'}),
                                                           (badf_type, {'spi': 0,
                                                                        'data': bytes(range(12))})]}))
                self.assertEqual(fback_raw[6], int(status))
                parsed = MH(io.BytesIO(fback_raw), len(fback_raw), extension=True).info
                self.assertIsInstance(parsed.status, FastBindingAcknowledgmentStatus)
                self.assertEqual(parsed.status, int(status))
                self.assertEqual(bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                                      checksum=parsed.chksum, data=parsed)), fback_raw)

                hi_raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34',
                                              type=Packet.Handover_Initiate_Message,
                                              data={'seq': 0x0102, 'assign': True, 'buffer': True,
                                                    'proxy': False, 'forward': False, 'code': 1,
                                                    'options': [
                                                        (apfx_type, {'code': code, 'prefix_length': 64,
                                                                     'address': '2001:db8:2::'}),
                                                        (mhlla_type,
                                                         {'address': b'\x00\x11\x22\x33\x44\x55\x66'})]}))
                parsed = MH(io.BytesIO(hi_raw), len(hi_raw), extension=True).info
                self.assertIsInstance(parsed.options[apfx_type].code, IPv6AddressPrefixCode)
                self.assertEqual(parsed.options[apfx_type].code, int(code))
                self.assertEqual(bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                                      checksum=parsed.chksum, data=parsed)), hi_raw)

    def test_mh_get_default_works_uniformly_through_the_inherited_method(self) -> None:
        """GitHub issue #935: ``get(key, default)`` is inherited, not overridden.

        :class:`FastBindingAcknowledgmentStatus` and
        :class:`IPv6AddressPrefixCode` are parented onto
        :class:`~pcapkit.corekit.enum.EnumLookup` (GitHub issue #930), which
        makes both **advertise** the base's two-argument ``get(key, default)``.
        This guards against either keeping a one-argument ``@staticmethod``
        override, which raises ``TypeError`` on a ``default``. The owner ruled on
        pull request #940 that the overrides are deleted rather than widened, so
        every class here, like :class:`LMAAddressCode` and
        :class:`LocalizedRoutingStatus`, has the one inherited implementation.
        """
        from pcapkit.protocols.internet.mh.protocol import (FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode, LMAAddressCode,
                                                   LocalizedRoutingStatus)
        from pcapkit.utilities.exceptions import EnumKeyError, EnumValueError

        classes = (FastBindingAcknowledgmentStatus, IPv6AddressPrefixCode,
                   LMAAddressCode, LocalizedRoutingStatus)

        with self.subTest('a default argument does not raise TypeError'):
            # This is exactly the call GitHub issue #935 reports as failing:
            # a second positional argument to a ``@staticmethod`` that declares
            # only one.
            for cls in classes:
                member = next(iter(cls))
                try:
                    cls.get('bogus', member)
                except TypeError as error:
                    self.fail(f'{cls.__name__}.get() rejects a default argument: {error}')

        with self.subTest('a name miss falls back to a default naming a real member'):
            for cls in classes:
                with self.subTest(cls=cls.__name__):
                    member = next(iter(cls))
                    self.assertIs(cls.get('bogus', member), member)
                    self.assertIs(cls.get('bogus', int(member)), member)

        with self.subTest('an int value miss falls back to a default naming a real member'):
            for cls in classes:
                with self.subTest(cls=cls.__name__):
                    member = next(iter(cls))
                    self.assertIs(cls.get(9999, member), member)

        with self.subTest('a default naming no registered member raises, not TypeError'):
            # The issue's own repro: a default that does not itself resolve
            # does not silently swallow the miss -- it falls through to the
            # same EnumKeyError ``key`` alone raises, uniformly on every class
            # here.
            for cls in classes:
                with self.subTest(cls=cls.__name__):
                    with self.assertRaises(EnumKeyError) as caught:
                        cls.get('bogus', 'also-bogus')
                    self.assertIn('bogus', str(caught.exception))

        with self.subTest('an unusable default on an int value miss raises EnumValueError'):
            for cls in classes:
                with self.subTest(cls=cls.__name__):
                    with self.assertRaises(EnumValueError):
                        cls.get(9999, 99999)

        with self.subTest('omitting default raises EnumKeyError'):
            for cls in classes:
                with self.subTest(cls=cls.__name__):
                    with self.assertRaises(EnumKeyError):
                        cls.get('bogus')

    def test_mh_local_enums_stay_closed_and_do_not_alias(self) -> None:
        """GitHub issue #880: the RFC-inline helper enums stay immutable.

        Companion to :meth:`test_mh_rfc5568_local_enums_cover_unregistered_value_sets`,
        which covers :class:`FastBindingAcknowledgmentStatus` and
        :class:`IPv6AddressPrefixCode`. This one covers the two enums that
        never had wire-level coverage in that test --
        :class:`LocalizedRoutingStatus` (:rfc:`6705#section-10.2`) and
        :class:`LMAAddressCode` (:rfc:`5949#section-6.2.2`) -- plus three
        properties the issue measured that are not specific to any one of
        them: the ``get()``-level aliasing defect, the ``_missing_`` range
        invariant, and what an unassigned code does once it reaches a real
        capture, over IPv4 and over IPv6: the MH parse reads it on as an
        ``int`` and warns (#3238).
        """
        import socket
        import struct

        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.mh.protocol import (MH, FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode, LMAAddressCode,
                                                   LocalizedRoutingStatus)
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import EnumValueError

        with self.subTest('LocalizedRoutingStatus and LMAAddressCode raise and have get()'):
            # Neither carries a hand-rolled ``get()`` (GitHub issue #880); both
            # inherit ``get``/``get_all`` from
            # :class:`~pcapkit.corekit.enum.EnumLookup` (GitHub issue #930), as
            # every non-registry enumeration does. This subtest pins the
            # immutable contract: the base's own ``get`` cannot mint, so an
            # unassigned value raises there exactly as it does through the bare
            # constructor.
            from pcapkit.utilities.exceptions import EnumKeyError

            for enum_cls, unassigned in ((LocalizedRoutingStatus, 50), (LMAAddressCode, 50)):
                with self.assertRaises(EnumValueError):
                    enum_cls(unassigned)
                self.assertTrue(hasattr(enum_cls, 'get'))
                with self.assertRaises(EnumValueError):
                    enum_cls.get(unassigned)
                with self.assertRaises(EnumKeyError):
                    enum_cls.get('NOT_A_REAL_MEMBER')

        with self.subTest('no name miss mints a member at the shared -1'):
            # This guards against ``get('bogus_one')`` minting a member at the
            # shared sentinel -1, and ``get('bogus_two')`` then resolving to
            # that same member -- a name that lies about itself. Both calls
            # must raise independently, and neither may touch the
            # class's own lookup tables while doing so.
            #
            # ``EnumKeyError`` rather than ``EnumValueError`` (GitHub issue
            # #923): these are *name* misses, and #923's ruling keeps a
            # name miss ``KeyError``-shaped after stdlib ``E['nosuch']``.
            from pcapkit.utilities.exceptions import EnumKeyError

            for enum_cls in (FastBindingAcknowledgmentStatus, IPv6AddressPrefixCode):
                before_members = dict(enum_cls._member_map_)  # pylint: disable=no-member
                before_values = dict(enum_cls._value2member_map_)  # pylint: disable=no-member
                with self.assertRaises(EnumKeyError):
                    enum_cls.get('bogus_one')
                with self.assertRaises(EnumKeyError):
                    enum_cls.get('bogus_two')
                self.assertEqual(enum_cls._member_map_, before_members)  # pylint: disable=no-member
                self.assertEqual(enum_cls._value2member_map_, before_values)  # pylint: disable=no-member

        with self.subTest("_missing_'s range invariant holds for all four"):
            # ``extend_enum`` installs a member at an explicit value without
            # consulting ``_missing_`` at all, which is how a value the class's
            # own guard rejects (e.g. -1) can end up a member of it. With no
            # minting path, no lookup -- in range or out of it --
            # may change the declared member set.
            for enum_cls in (FastBindingAcknowledgmentStatus, IPv6AddressPrefixCode,
                             LocalizedRoutingStatus, LMAAddressCode):
                before = len(list(enum_cls))
                for bad_value in (-1, 50, 256):
                    with self.assertRaises(EnumValueError):
                        enum_cls(bad_value)
                self.assertEqual(len(list(enum_cls)), before)
                self.assertTrue(all(0 <= int(member) <= 255 for member in enum_cls))

        with self.subTest('over IPv4, an unassigned wire byte reads on and warns'):
            # All four are read from an unvalidated wire byte. A code the RFC
            # leaves unassigned is kept as an ``int`` with a ``ProtocolWarning``
            # (#3238), so the MH layer, and the IPv4 frame, rebuild as captured.
            from pcapkit.utilities.warnings import ProtocolWarning

            def wrap_in_ipv4(mh_payload: bytes) -> IPv4:
                header = struct.pack(
                    '>BBHHHBBH4s4s', 0x45, 0, 20 + len(mh_payload), 0, 0, 64,
                    int(TransType.Mobility_Header), 0,
                    socket.inet_aton('127.0.0.1'), socket.inet_aton('127.0.0.1'),
                )
                raw = header + mh_payload
                return IPv4(io.BytesIO(raw), len(raw))

            fback_raw = bytearray(bytes(MH.from_fields(
                next=TransType.UDP, checksum=b'\x12\x34', type=Packet.Fast_Binding_Acknowledgment,
                data={'status': FastBindingAcknowledgmentStatus.Insufficient_resources,
                      'key_mngt': True, 'seq': 0x1234, 'lifetime': 40, 'options': []})))
            fback_raw[6] = 50  # unassigned FastBindingAcknowledgmentStatus byte

            lra_raw = bytearray(bytes(MH.from_fields(
                next=TransType.UDP, checksum=b'\x12\x34', type=Packet.Localized_Routing_Acknowledgment,
                data={'seq': 4, 'unsolicited': True,
                      'status': LocalizedRoutingStatus.Localized_Routing_Not_Allowed,
                      'lifetime': 600})))
            lra_raw[9] = 50  # unassigned LocalizedRoutingStatus byte

            for raw, enum_cls in ((fback_raw, FastBindingAcknowledgmentStatus),
                                  (lra_raw, LocalizedRoutingStatus)):
                with self.assertWarnsRegex(ProtocolWarning, f'50 is no {enum_cls.__name__}'):
                    ip = wrap_in_ipv4(bytes(raw))
                self.assertIsInstance(ip.payload, MH)
                self.assertEqual((type(ip.payload.info.status), ip.payload.info.status), (int, 50))
                self.assertEqual(IPv4.from_data(ip.info).data, ip.data)

        with self.subTest('over IPv6, the walk goes on past the MH slot'):
            # IPv6 walks Mobility Header as an extension header, and the header
            # reads on, so it is one and the walk carries on past it.
            def wrap_in_ethernet_ipv6(mh_payload: bytes) -> Ethernet:
                ipv6_header = struct.pack(
                    '>IHBB', 6 << 28, len(mh_payload), int(TransType.Mobility_Header), 64,
                ) + (b'\x00' * 15 + b'\x01') * 2
                eth_header = bytes.fromhex('001122334455' '667788990011') + struct.pack('>H', 0x86DD)
                raw = eth_header + ipv6_header + mh_payload
                return Ethernet(io.BytesIO(raw), len(raw))

            from pcapkit.protocols.internet.ipv6.protocol import IPv6

            with self.assertWarnsRegex(ProtocolWarning, '50 is no FastBindingAcknowledgmentStatus'):
                eth = wrap_in_ethernet_ipv6(bytes(fback_raw))
            self.assertIsInstance(eth.payload, IPv6)
            self.assertEqual([type(ext) for _, ext in eth.payload.extension_headers.items(multi=True)],
                             [MH])
            self.assertNotIsInstance(eth.payload.payload, (MH, Raw))
            self.assertEqual(Ethernet.from_data(eth.info).data, eth.data)

    def test_mh_message_flags_pack_each_bit_independently(self) -> None:
        """Regression test: a cleared flag must not be emitted as a set bit.

        This guards against :class:`~pcapkit.corekit.fields.strings.BitField`
        seeding its per-bit buffer with NUL bytes and then truth-testing it, so
        that the ASCII ``b'0'`` written for a cleared bit reads back as set and
        every named bit comes out as ``1`` regardless of the value handed in.
        """
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        # A|H|L|K, one flag set at a time, c.f. RFC 5568 section 6.2.2.
        for flag, octets in [('ack', b'\x80\x00'), ('home', b'\x40\x00'),
                             ('lla_compat', b'\x20\x00'), ('key_mngt', b'\x10\x00')]:
            with self.subTest(flag):
                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x00\x00',
                                           type=Packet.Fast_Binding_Update,
                                           data={'seq': 0, 'ack': False, 'home': False,
                                                 'lla_compat': False, 'key_mngt': False,
                                                 flag: True, 'lifetime': 4, 'options': []}))
                self.assertEqual(raw[8:10], octets)

        # U|P|F of the HAck message, c.f. RFC 5949 section 6.1.2.
        for flag, octet in [('buffer', 0x80), ('proxy', 0x40), ('forward', 0x20)]:
            with self.subTest(flag):
                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x00\x00',
                                           type=Packet.Handover_Acknowledge_Message,
                                           data={'seq': 0, 'buffer': False, 'proxy': False,
                                                 'forward': False, flag: True, 'code': 0,
                                                 'options': []}))
                self.assertEqual(raw[8], octet)

    def test_mh_padding_options_parse_from_the_wire(self) -> None:
        """A ``Pad1`` option must consume exactly one octet, wherever it sits.

        Per :rfc:`6275#section-6.2.5` the two padding options do not share a wire
        shape: ``Pad1`` is a lone type octet with no ``Option Length`` field at
        all, while ``PadN`` is a type octet, a length octet, and that many data
        octets. Reading a length octet that is not there consumes the *next*
        option's type byte instead, so every case below puts something after the
        padding.

        The header is a Binding Refresh Request with ``Header Len`` 1, i.e. 16
        octets: 6 of fixed header, 2 of the message's own reserved field, and 8
        of mobility options.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        header = b'\x3b\x01\x00\x00\x00\x00' + b'\x00\x00'
        cases = (
            ('pad1 then padn', b'\x00' + b'\x01\x05\x00\x00\x00\x00\x00',
             [(Option.Pad1, 1), (Option.PadN, 7)]),
            ('pad1 then a real option then pad1', b'\x00' + b'\x02\x02\x00\x0a' + b'\x00\x00\x00',
             [(Option.Pad1, 1), (Option.Binding_Refresh_Advice, 4),
              (Option.Pad1, 1), (Option.Pad1, 1), (Option.Pad1, 1)]),
            ('eight pad1 in a row', b'\x00' * 8, [(Option.Pad1, 1)] * 8),
            ('pad1 as the final octet', b'\x01\x05\x00\x00\x00\x00\x00' + b'\x00',
             [(Option.PadN, 7), (Option.Pad1, 1)]),
            ('padn is unaffected', b'\x01\x06\x00\x00\x00\x00\x00\x00',
             [(Option.PadN, 8)]),
        )

        for name, options, expected in cases:
            with self.subTest(case=name):
                raw = header + options
                self.assertEqual(len(raw), 16)

                info = MH(raw, extension=True).info
                self.assertEqual(info.length, 16)
                self.assertEqual(
                    [(code, opt.length) for code, opt in info.options.items(multi=True)],
                    expected,
                )
                self.assertEqual(bytes(MH.from_fields(next=info.next, type=info.type,
                                                      checksum=info.chksum, data=info)), raw)

    def test_mh_padding_option_schema_sizes_itself(self) -> None:
        """The padding option schema on its own, and the helper behind it.

        :func:`~pcapkit.protocols.internet.mh.schema.pad_opt_data_len` has to read
        a skipped conditional field -- which is recorded as
        :data:`~pcapkit.corekit.sentinels.NO_VALUE`, not omitted -- as zero
        padding octets, rather than handing that singleton to
        :class:`~pcapkit.corekit.fields.strings.PaddingField` where it becomes an
        unusable :mod:`struct` template.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.corekit.sentinels import NO_VALUE
        from pcapkit.protocols.internet.mh import schema

        self.assertEqual(schema.pad_opt_data_len({}), 0)
        self.assertEqual(schema.pad_opt_data_len({'length': NO_VALUE}), 0)
        self.assertEqual(schema.pad_opt_data_len({'length': None}), 0)
        self.assertEqual(schema.pad_opt_data_len({'length': 4}), 4)

        # a Pad1 option on its own: one octet read, the next left for whatever follows
        stream = io.BytesIO(b'\x00\x2a')
        pad1 = schema.PadOption.unpack(stream, 2, {})
        self.assertEqual(pad1.type, Option.Pad1)
        self.assertEqual(pad1.length, 0)
        self.assertEqual(len(pad1), 1)
        self.assertEqual(bytes(pad1), b'\x00')
        self.assertEqual(stream.tell(), 1)

        # a PadN option spans its length octet plus that many data octets
        stream = io.BytesIO(b'\x01\x02\xaa\xbb\xcc')
        padn = schema.PadOption.unpack(stream, 5, {})
        self.assertEqual(padn.type, Option.PadN)
        self.assertEqual(padn.length, 2)
        self.assertEqual(len(padn), 4)
        self.assertEqual(bytes(padn), b'\x01\x02\xaa\xbb')
        self.assertEqual(stream.tell(), 4)

    def test_mh_padding_option_data_model_round_trips(self) -> None:
        """Re-making a parsed padding option must give back the same octets.

        The data model's ``length`` counts the whole option while the schema's is
        the ``Option Length`` field, so copying one into the other unconverted
        produced a ``PadN`` two octets longer than the one that was parsed.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.data import PadOption
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        for code, total in ((Option.Pad1, 1), (Option.PadN, 3), (Option.PadN, 6)):
            with self.subTest(option=code.name, length=total):
                made = proto._make_opt_pad(code, PadOption(type=code, length=total,
                                                           data=bytes(max(total - 2, 0))))
                self.assertEqual(made.type, code)
                self.assertEqual(len(made.pack()), total)

    def test_mh_constructed_header_round_trips(self) -> None:
        """Construction must declare the number of octets it actually emits.

        The Mobility Header is a multiple of 8 octets and ``Header Len`` counts
        those units less one [:rfc:`6275#section-6.1.1`]. Its fixed part is six
        octets, so it is ``len(message data) + 6`` that has to be aligned -- a
        different modulus from the 2-octet fixed part of an IPv6 options header.
        Rounding ``Header Len`` up without emitting the padding to match sent the
        re-parse off the end of the buffer.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        brr = Packet.Binding_Refresh_Request
        cases = (
            # 2 octets of reserved + a 6-octet PadN = 8, so 6 + 8 = 14 needs 2
            # more, which are one PadN of Option Length 0 (#1793)
            ('padn then a two-octet padn', [(Option.PadN, {'length': 6})], 16),
            # 2 + 8 = 10, and 6 + 10 = 16 is already aligned
            ('padn, already aligned', [(Option.PadN, {'length': 8})], 16),
            # 2 + 4 = 6, and 6 + 6 = 12 needs 4 more octets
            ('real option then padn', [(Option.Binding_Refresh_Advice, {'interval': 10})], 16),
            # no options at all: 6 + 2 = 8 is aligned, so MH needs no padding here
            # where an IPv6 options header would need 6 octets of it
            ('no options', [], 8),
        )

        for name, options, size in cases:
            with self.subTest(case=name):
                built = MH.from_fields(next=TransType.IPv6_NoNxt, type=brr, checksum=b'\x00\x00',
                                       data={'options': list(options)})
                raw = bytes(built)

                self.assertEqual(len(raw), size)
                self.assertEqual(len(raw) % 8, 0)
                # the declared length and the emitted length must be the same
                self.assertEqual((raw[1] + 1) * 8, len(raw))

                parsed = MH(raw, extension=True).info
                self.assertEqual(parsed.length, size)
                self.assertEqual(bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                                      checksum=parsed.chksum, data=parsed)), raw)

    def test_mh_opaque_message_body_is_padded_with_a_warning(self) -> None:
        """An opaque message body is padded to alignment, with a warning.

        A message whose body is raw bytes carries no mobility options, so the
        padding goes into the body itself. Warning and returning it unchanged is
        not enough: ``length`` is ``(len(data) + 6) // 8 - 1``, which floors, so the
        header would ship declaring 8 octets while emitting 10, 12 or 14, and a
        parser reads 8 and misinterprets the rest.

        """
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = object.__new__(MH)

        # without the fix, each of these emits 6 + n octets while declaring only 8
        for n in (4, 6, 8):
            with self.subTest(body=n):
                with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warned:
                    padded = proto._pad_mh_message(b'\x00' * n)
                self.assertEqual(warned.call_count, 1)
                self.assertIs(warned.call_args.args[1], ProtocolWarning)

                # the emitted header is exactly what it declares
                total = 6 + len(padded)
                self.assertEqual(total % 8, 0)
                self.assertEqual(((len(padded) + 6) // 8) * 8, total)

        # an already-aligned body needs no padding, is returned untouched, and says
        # nothing -- the warning is only for a body the caller will not get back
        # byte-for-byte
        for n in (2, 10):
            with self.subTest(body=n):
                body = b'\x00' * n
                with mock.patch('pcapkit.protocols.internet.mh.protocol.warn') as warned:
                    self.assertIs(proto._pad_mh_message(body), body)
                warned.assert_not_called()

        # and the whole header comes out 8-octet aligned when it can be padded
        raw = bytes(MH.from_fields(next=TransType.IPv6_NoNxt, type=Packet.Binding_Refresh_Request,
                                   checksum=b'\x00\x00', data={'options': []}))
        self.assertEqual(len(raw) % 8, 0)

    def test_mh_every_registered_code_has_both_handlers(self) -> None:
        """Every registry entry must name a parser *and* a constructor.

        The dispatch tables map a code to a bare method-name stem, and a stem
        naming a method that does not exist falls back to the generic handler
        silently -- no import fails, no test fails, the option simply stops being
        decoded. So the mapping is checked against the class rather than trusted.
        """
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        for enum, registry, read_pre, make_pre in (
            (Packet, '__message__', '_read_msg_', '_make_msg_'),
            (Option, '__option__', '_read_opt_', '_make_opt_'),
            (CGAExtension, '__extension__', '_read_ext_', '_make_ext_'),
        ):
            table = MH.__dict__[registry]
            # every registered code, not just the ones the table happens to hold
            self.assertEqual(sorted(table), sorted(enum),
                             f'{registry} does not cover its whole registry')
            for member in enum:
                stem = table[member]
                with self.subTest(registry=registry, code=member.name):
                    self.assertIsInstance(stem, str)
                    self.assertTrue(hasattr(MH, f'{read_pre}{stem}'),
                                    f'{read_pre}{stem} is missing')
                    self.assertTrue(hasattr(MH, f'{make_pre}{stem}'),
                                    f'{make_pre}{stem} is missing')

    def test_mh_pmipv6_timestamp_is_not_an_ntp_timestamp(self) -> None:
        """:rfc:`5213#section-8.8` is not :rfc:`1305`, and must not be read as it.

        The two are both 64-bit timestamps carried in a mobility option, which is
        exactly why they are easy to conflate. They agree on nothing else: the
        replay-protection option counts from 1900 in a 32/32 split, and the
        timestamp option counts from 1970 in a 48/16 one.
        """
        import datetime as dt

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        # 1 January 2000 00:00:00 UTC, exactly, with no fractional part
        epoch_2000 = 946_684_800
        schema = proto._make_opt_timestamp(  # type: ignore[arg-type]
            Option.Timestamp_Option, seconds=epoch_2000, fraction=0)
        self.assertEqual(schema.length, 8)
        self.assertEqual(schema.timestamp, {'seconds': epoch_2000, 'fraction': 0})

        data = proto._read_opt_timestamp(schema, options=None)  # type: ignore[arg-type]
        self.assertEqual(data.timestamp,
                         dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc))
        self.assertEqual((data.pmip_timestamp.seconds, data.pmip_timestamp.fraction),
                         (epoch_2000, 0))

        # a half-second is 0x8000 of the 16-bit fraction, and survives the trip
        half = proto._make_opt_timestamp(  # type: ignore[arg-type]
            Option.Timestamp_Option, seconds=epoch_2000, fraction=0x8000)
        parsed = proto._read_opt_timestamp(half, options=None)  # type: ignore[arg-type]
        self.assertEqual((parsed.pmip_timestamp.seconds, parsed.pmip_timestamp.fraction),
                         (epoch_2000, 0x8000))
        self.assertEqual(
            proto._make_opt_timestamp(Option.Timestamp_Option, parsed).pack(),  # type: ignore[arg-type]
            half.pack())

    def test_mh_geo_location_degrees_are_signed(self) -> None:
        """The geo-location degrees are 24-bit two's complement.

        A :class:`~pcapkit.corekit.fields.strings.BitField` reads a sub-field
        unsigned, which is right for every other bit-packed field in the mobility
        header and wrong for these two, so a southern latitude read as an unsigned
        integer comes out as a number just under 2**24 rather than a negative one.
        """
        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        # 33 degrees 52 minutes south, 151 degrees 12 minutes east
        raw_lat, raw_lon = -1_109_852, 4_953_047
        schema = proto._make_opt_ani(  # type: ignore[arg-type]
            Option.Access_Network_Identifier,
            suboptions=[(ANISuboption.Geo_Location,
                         {'raw_latitude': raw_lat, 'raw_longitude': raw_lon})])

        # the wire carries them unsigned, as two 24-bit fields
        sub = schema.suboptions[0]
        self.assertEqual(sub.location['latitude'], raw_lat & 0xFFFFFF)
        self.assertEqual(sub.location['longitude'], raw_lon)

        data = proto._read_opt_ani(schema, options=None)  # type: ignore[arg-type]
        geo = data.suboptions[ANISuboption.Geo_Location]
        self.assertEqual(geo.raw_latitude, raw_lat)
        self.assertEqual(geo.raw_longitude, raw_lon)
        self.assertLess(geo.latitude, 0)
        self.assertGreater(geo.longitude, 0)
        self.assertAlmostEqual(geo.latitude, raw_lat / 2 ** 15, places=6)

        # and the signed values, not the decoded floats, are what gets re-encoded
        again = proto._make_opt_ani(Option.Access_Network_Identifier, data)  # type: ignore[arg-type]
        self.assertEqual(again.pack(), schema.pack())

    def test_mh_multiprefix_extension_length_matches_its_payload(self) -> None:
        """The Multi-Prefix CGA extension declares the length it emits.

        ``_make_ext_multiprefix`` computed ``1 + len(prefixes) * 16`` for an
        extension whose data is a 4-octet flag word followed by one **8**-octet
        prefix apiece, so two prefixes declared 33 data octets where 20 were
        written and a re-parse ran off the end. Re-making a *parsed* extension was
        broken separately: the data model holds the prefixes as a :obj:`tuple`,
        which :class:`~pcapkit.corekit.fields.collections.ListField` refuses.
        """
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        for count in (0, 1, 2, 5):
            with self.subTest(prefixes=count):
                schema = proto._make_ext_multiprefix(  # type: ignore[arg-type]
                    CGAExtension.Multi_Prefix, flag=True, prefixes=list(range(count)))
                packed = schema.pack()

                # the declared data length is exactly the data emitted
                self.assertEqual(schema.length, 4 + count * 8)
                self.assertEqual(len(packed), schema.length + 4)

                data = proto._read_ext_multiprefix(schema, extensions=None)  # type: ignore[arg-type]
                self.assertEqual(data.prefixes, tuple(range(count)))
                self.assertTrue(data.flag)

                # and a parsed extension can be re-made, tuple prefixes and all
                again = proto._make_ext_multiprefix(  # type: ignore[arg-type]
                    CGAExtension.Multi_Prefix, data)
                self.assertEqual(again.pack(), packed)

    def test_mh_experimental_cga_extensions_round_trip(self) -> None:
        """:rfc:`4581#section-3`'s three experimental extension types.

        The RFC assigns the codepoints and gives their extension data no structure
        at all, so an opaque payload is the whole of the correct parse rather than
        a placeholder for a better one. All three share a handler.

        The ``data.length`` assertion below is ``len(payload) + 4``, not
        ``len(payload) + 2`` (#512): the latter contradicts the
        ``len(schema.pack())`` assertion above it -- the same test
        would prove the wire is ``len(payload) + 4`` and then assert the parsed
        length two octets less. The ``+ 4`` is the wire's own count:
        a CGA extension's Extension Type and Extension Data Length are two octets
        each [:rfc:`4581#section-2`], not one each as an :rfc:`6275#section-6.2`
        mobility option's are.
        """
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        for code in (CGAExtension.Exp_FFFD, CGAExtension.Exp_FFFE, CGAExtension.Exp_FFFF):
            for payload in (b'', b'\x01', bytes(range(16))):
                with self.subTest(code=code.name, size=len(payload)):
                    schema = proto._make_ext_exp(code, data=payload)  # type: ignore[arg-type]
                    self.assertEqual(schema.length, len(payload))
                    self.assertEqual(len(schema.pack()), len(payload) + 4)

                    data = proto._read_ext_exp(schema, extensions=None)  # type: ignore[arg-type]
                    self.assertEqual(data.type, code)
                    self.assertEqual(data.length, len(payload) + 4)
                    self.assertEqual(data.length, len(schema.pack()))
                    self.assertEqual(data.data, payload)

                    again = proto._make_ext_exp(code, data)  # type: ignore[arg-type]
                    self.assertEqual(again.pack(), schema.pack())

    def test_mh_cga_extension_length_counts_the_four_octet_header(self) -> None:
        """Every CGA extension reader must report the octets actually on the wire (#512).

        All three readers -- :meth:`~pcapkit.protocols.internet.mh.protocol.MH._read_ext_none`,
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._read_ext_multiprefix` and
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._read_ext_exp` -- must not pass
        their ``Extension Data Length`` through
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._mh_option_length`, which adds the
        ``2`` octets an :rfc:`6275#section-6.2` mobility option's Option Type and
        Option Length occupy. A CGA extension's header is twice that: per
        :rfc:`4581#section-2` the ``Extension Type`` is a *"16-bit identifier"* and
        the ``Extension Data Length`` a *"16-bit unsigned integer"* counting
        *"[t]he length of the Extension Data field of this option, in octets"*.
        :rfc:`5535#section-5` says the same from the other side: its ``Ext Len`` is
        the length *"not including the first 4 octets"*.

        Through that helper every parsed extension would report a length two
        octets short of what it consumed. ``len(schema.pack())`` is the arbiter
        here -- the write side measures the real thing, which is why only the
        read side is at stake.
        """
        from pcapkit.const.mh.cga_extension import CGAExtension
        from pcapkit.corekit.cga import schema as cgaschema
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh import schema

        proto = object.__new__(MH)

        # the exact measurement from #512: 8 octets on the wire, Extension Data
        # Length 4. Those type octets are 0x0012, so a dispatched read would reach
        # _read_ext_multiprefix; the unknown reader is called directly here because
        # it is the reader the issue measured.
        wire = bytes.fromhex('00120004deadbeef')
        self.assertEqual(len(wire), 8)
        unknown = cgaschema.UnknownExtension.unpack(wire)
        self.assertEqual(unknown.length, 4)
        self.assertEqual(len(unknown.pack()), 8)
        self.assertEqual(
            proto._read_ext_none(unknown, extensions=None).length, 8)  # type: ignore[arg-type]

        cases = (
            ('unknown', proto._read_ext_none,
             lambda n: cgaschema.UnknownExtension(
                 type=CGAExtension.get(0x0001), length=n, data=bytes(n))),
            ('experimental', proto._read_ext_exp,
             lambda n: cgaschema.ExperimentalExtension(
                 type=CGAExtension.Exp_FFFF, length=n, data=bytes(n))),
        )
        for name, reader, build in cases:
            for size in (0, 1, 4, 16, 255):
                with self.subTest(extension=name, data=size):
                    built = build(size)
                    packed = built.pack()
                    self.assertEqual(len(packed), size + 4)

                    # the reported length is the octet count, not the data count
                    parsed = reader(built, extensions=None)  # type: ignore[arg-type]
                    self.assertEqual(parsed.length, len(packed))
                    self.assertEqual(parsed.length, size + 4)

                    # and it survives a real unpack of those same octets
                    reparsed = reader(type(built).unpack(packed),  # type: ignore[arg-type]
                                      extensions=None)
                    self.assertEqual(reparsed.length, len(packed))

        # multi-prefix carries a 4-octet flag word plus 8 octets per prefix
        for count in (0, 1, 2, 5):
            with self.subTest(extension='multiprefix', prefixes=count):
                built = proto._make_ext_multiprefix(  # type: ignore[arg-type]
                    CGAExtension.Multi_Prefix, flag=True, prefixes=list(range(count)))
                packed = built.pack()
                self.assertEqual(built.length, 4 + count * 8)
                self.assertEqual(len(packed), built.length + 4)

                parsed = proto._read_ext_multiprefix(built, extensions=None)  # type: ignore[arg-type]
                self.assertEqual(parsed.length, len(packed))

        # the dispatching entry point agrees too, for every registered reader
        extensions = proto._read_cga_extensions([
            cgaschema.UnknownExtension(type=CGAExtension.get(0x0001), length=2, data=b'xx'),
            cgaschema.ExperimentalExtension(type=CGAExtension.Exp_FFFD, length=3, data=b'yyy'),
            proto._make_ext_multiprefix(  # type: ignore[arg-type]
                CGAExtension.Multi_Prefix, flag=False, prefixes=[7]),
        ])
        self.assertEqual(
            [ext.length for ext in extensions.values()],
            [2 + 4, 3 + 4, 12 + 4],
        )

    def test_mh_option_and_extension_length_helpers_do_not_share_a_header_width(self) -> None:
        """The two wire-unit helpers are distinct because the two headers are (#512).

        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._mh_option_length` is correct and
        stays correct -- an :rfc:`6275#section-6.2` mobility option's Option Type and
        Option Length are one octet each. What it must not do is serve CGA
        extensions too, whose two header fields are 16 bits each
        [:rfc:`4581#section-2`]. This pins both contracts side by side so the next
        reader picks the right one, and pins the ``+2`` against being "fixed" to
        ``+4`` to suit the CGA extension readers, where the defect of #512 lies.
        """
        from pcapkit.protocols.internet.mh.protocol import MH

        # the numbers quoted in #512
        self.assertEqual(MH._mh_option_length(4), 6)
        self.assertEqual(MH._mh_extension_length(4), 8)

        for stored in (0, 1, 2, 4, 12, 16, 255):
            with self.subTest(stored=stored):
                self.assertEqual(MH._mh_option_length(stored), stored + 2)
                self.assertEqual(MH._mh_extension_length(stored), stored + 4)
                self.assertEqual(
                    MH._mh_extension_length(stored) - MH._mh_option_length(stored), 2)

        # a real mobility option round-trips through the 2-octet helper
        from pcapkit.protocols.internet.mh import schema
        option = schema.BindingRefreshAdviceOption.unpack(bytes.fromhex('02020064'))
        self.assertEqual(MH._mh_option_length(option.length), 4)
        self.assertEqual(MH._mh_option_length(option.length), len(option.pack()))

    def test_mh_pad_option_reader_delegates_to_the_option_length_helper(self) -> None:
        """``_read_opt_pad`` must route through the helper, not open-code ``clen + 2`` (#517).

        #509 extracted
        :meth:`~pcapkit.protocols.internet.mh.protocol.MH._mh_option_length` so that "a future
        fix to this arithmetic only has to happen once", and the equivalent branch of
        ``hopopt/protocol.py`` and ``ipv6_opts/protocol.py`` routes through each module's own helper.
        Guards against the
        ``mh/protocol.py`` branch open-coding ``clen + 2``, which keeps the arithmetic twice in
        the very file that holds the helper.

        A value assertion cannot catch that -- ``clen + 2`` and the helper return the
        same number, so the conversion is behaviour-neutral and
        ``test_mh_padding_options_parse_from_the_wire`` passes either way. What is
        testable is the *delegation*: patch the helper and a converted reader follows
        it, while an open-coded one ignores it.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh import schema

        proto = object.__new__(MH)
        padn = schema.PadOption(type=Option.PadN, length=5)

        # unpatched: the helper's real answer
        self.assertEqual(proto._read_opt_pad(padn, options=None).length, 7)  # type: ignore[arg-type]

        # patched: a converted reader reports the sentinel, an open-coded one says 7
        with mock.patch.object(MH, '_mh_option_length',
                               staticmethod(lambda n: 1000 + n)):
            self.assertEqual(
                proto._read_opt_pad(padn, options=None).length, 1005)  # type: ignore[arg-type]

        # Pad1 is the documented exception: one octet, and it must not call the helper
        pad1 = schema.PadOption(type=Option.Pad1, length=0)
        with mock.patch.object(MH, '_mh_option_length',
                               staticmethod(lambda n: 1000 + n)):
            self.assertEqual(
                proto._read_opt_pad(pad1, options=None).length, 1)  # type: ignore[arg-type]

    def test_mh_pmipv6_options_round_trip_byte_for_byte(self) -> None:
        """Every mobility option this module decodes must survive a round trip.

        ``make`` then ``read`` then ``make`` again has to give identical octets,
        and the parse must land on a real handler rather than falling through to
        :class:`~pcapkit.protocols.internet.mh.data.UnassignedOption` -- a
        fall-through is what a missing dispatch entry looks like, and it does not
        raise.

        Note:
            :attr:`~pcapkit.const.mh.option.Option.CGA_Parameters` is absent,
            deliberately: it parses (see
            :meth:`test_mh_cga_parameters_option_parses`), but this test's
            stricter round-trip identity is not verified for it -- a separate,
            deliberate scope decision, not implied by parsing alone.
        """
        import ipaddress

        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.qos_attribute import QoSAttribute
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.data import UnassignedOption
        from pcapkit.protocols.internet.mh.protocol import MH

        v6 = '2001:db8::1'
        v4 = '198.51.100.7'

        cases = {
            Option.Pad1: {},
            Option.PadN: {'length': 6},
            Option.Binding_Refresh_Advice: {'interval': 300},
            Option.Alternate_Care_of_Address: {'address': v6},
            Option.Nonce_Indices: {'home': 1, 'careof': 2},
            Option.Authorization_Data: {'data': bytes(range(8))},
            Option.Mobile_Network_Prefix_Option: {'prefix': '2001:db8:1::/64'},
            Option.Mobility_Header_Link_Layer_Address_option: {'address': b'\x00\x11\x22\x33\x44\x55'},
            Option.MN_ID_OPTION_TYPE: {'identifier': ipaddress.ip_address(v6)},
            Option.AUTH_OPTION_TYPE: {'spi': 0xdeadbeef, 'data': bytes(range(10))},
            # a fixed moment, NTP 0x83aa7e80.40000000, as omitted it is the current time (#3567);
            # an interval rather than a timestamp, so the builder still converts one
            Option.MESG_ID_OPTION_TYPE: {'interval': datetime.datetime(1970, 1, 1, microsecond=250000,
                                                                       tzinfo=datetime.timezone.utc)},
            Option.CGA_Parameters_Request: {},
            Option.Signature: {'signature': bytes(range(16))},
            Option.Permanent_Home_Keygen_Token: {'token': bytes(range(8))},
            Option.Care_of_Test_Init: {},
            Option.Care_of_Test: {'token': bytes(range(8))},
            Option.DNS_UPDATE_TYPE: {'remove': True, 'identity': b'mn.example.com'},
            Option.Experimental_Mobility_Option: {'data': b'\x01\x02\x03\x04'},
            Option.Vendor_Specific_Mobility_Option: {'vendor': 32473, 'subtype': 3,
                                                     'data': b'\xaa\xbb'},
            Option.Service_Selection_Mobility_Option: {'identifier': 'ims'},
            Option.Binding_Authorization_Data_for_FMIPv6: {'spi': 1, 'data': bytes(range(12))},
            Option.Home_Network_Prefix_Option: {'prefix_length': 64, 'prefix': '2001:db8:1::'},
            Option.Handoff_Indicator_Option: {'hi': 2},
            Option.Access_Technology_Type_Option: {'att': 4},
            Option.Mobile_Node_Link_layer_Identifier_Option: {'lli': b'\x00\x11\x22\x33\x44\x55'},
            Option.Link_local_Address_Option: {'address': 'fe80::1'},
            Option.Timestamp_Option: {'seconds': 1_700_000_000, 'fraction': 0x8000},
            Option.Restart_Counter: {'counter': 7},
            Option.IPv4_Home_Address: {'prefix_length': 24, 'address': v4,
                                       'request_prefix': True},
            Option.IPv4_Address_Acknowledgement: {'status': 0, 'prefix_length': 24,
                                                  'address': v4},
            Option.NAT_Detection: {'force': True, 'refresh': 110},
            Option.IPv4_Care_of_Address: {'address': v4},
            Option.GRE_Key_Option: {'key': 0x11223344},
            Option.Mobility_Header_IPv6_Address_Prefix: {'code': 2, 'prefix_length': 64,
                                                         'address': '2001:db8:2::'},
            Option.Binding_Identifier: {'bid': 5, 'status': 0, 'simultaneous': True,
                                        'bid_pri': 3, 'address': v6},
            Option.IPv4_Home_Address_Request: {'prefix_length': 32, 'address': v4},
            Option.IPv4_Home_Address_Reply: {'status': 0, 'prefix_length': 32, 'address': v4},
            Option.IPv4_Default_Router_Address: {'address': v4},
            Option.IPv4_DHCP_Support_Mode: {'mode': 1},
            Option.Context_Request_Option: {'requests': [(22, b''),
                                                         (19, b'\x00\x00~\xd9\x03')]},
            Option.Local_Mobility_Anchor_Address_Option: {'code': 1, 'address': v6},
            Option.Mobile_Node_Link_local_Address_Interface_Identifier_Option: {
                'iid': bytes(range(8))},
            Option.Transient_Binding: {'late': True, 'lifetime': 5},
            Option.Flow_Summary_Mobility_Option: {'fid': [1, 2, 3]},
            Option.Flow_Identification_Mobility_Option: {
                'fid': 7, 'fid_pri': 2, 'status': 0,
                'suboptions': [
                    (FlowIDSuboption.BID_Reference, {'bid': [1, 2]}),
                    (FlowIDSuboption.Traffic_Selector, {'ts_format': 2,
                                                        'selector': b'\x00\x01\x02\x03'}),
                    (FlowIDSuboption.Flow_Binding_Action, {'action': 11}),
                    (FlowIDSuboption.Target_Care_of_Address, {'address': v6}),
                    (FlowIDSuboption.PadN, {'length': 2}),
                    (FlowIDSuboption.Pad, {}),
                ],
            },
            Option.Redirect_Capability_Mobility_Option: {},
            Option.Redirect_Mobility_Option: {'ipv6': v6},
            Option.Load_Information_Mobility_Option: {
                'priority': 10, 'sessions_in_use': 100, 'max_sessions': 1000,
                'used_capacity': 55, 'max_capacity': 999},
            Option.Alternate_IPv4_Care_of_Address: {'address': v4},
            Option.Mobile_Node_Group_Identifier: {'subtype': 1, 'group_id': 42},
            Option.MAG_IPv6_Address: {'address_length': 128, 'address': v6},
            Option.Access_Network_Identifier: {
                'suboptions': [
                    (ANISuboption.Network_Identifier, {'utf8': True, 'net_name': b'wifi',
                                                       'ap_name': b'\x00\x11\x22\x33\x44\x55'}),
                    (ANISuboption.Geo_Location, {'raw_latitude': -1234567,
                                                 'raw_longitude': 987654}),
                    (ANISuboption.Operator_Identifier, {'op_id_type': 2,
                                                        'identifier': b'example.com'}),
                    (ANISuboption.Civic_Location, {'format': 0, 'location': b'GB\x01\x02'}),
                    (ANISuboption.MAG_Group_Identifier, {'group_id': 9}),
                    (ANISuboption.ANI_Update_Timer, {'timer': 15}),
                ],
            },
            Option.IPv4_Traffic_Offload_Selector: {
                'mode': True,
                'selector': [(FlowIDSuboption.Traffic_Selector,
                              {'ts_format': 1, 'selector': b'\x00\x01\x02\x03'})],
            },
            Option.Dynamic_IP_Multicast_Selector: {'protocol': 143, 'mode': True,
                                                   'records': 1, 'data': bytes(range(8))},
            Option.Delegated_Mobile_Network_Prefix: {'prefix_length': 56,
                                                     'prefix': '2001:db8:3::'},
            Option.Active_Multicast_Subscription_IPv4: {'igmp_type': 0x22,
                                                        'context': bytes(range(8))},
            Option.Active_Multicast_Subscription_IPv6: {'mld_type': 143,
                                                        'context': bytes(range(20))},
            Option.Quality_of_Service: {
                'sr_id': 3, 'dscp': 46, 'oc': 1,
                'attributes': [
                    (QoSAttribute.Per_MN_Agg_Max_DL_Bit_Rate, {'rate': 1_000_000}),
                    (QoSAttribute.Per_Session_Agg_Max_UL_Bit_Rate,
                     {'service': True, 'exclude': True, 'rate': 500_000}),
                    (QoSAttribute.Allocation_Retention_Priority,
                     {'priority_level': 5, 'preemption_capability': 1,
                      'preemption_vulnerability': 0}),
                    (QoSAttribute.QoS_Traffic_Selector, {'ts_format': 2,
                                                         'selector': b'\x01\x02'}),
                    (QoSAttribute.QoS_Vendor_Specific_Attribute,
                     {'vendor': 32473, 'subtype': 1, 'data': b'\xff'}),
                ],
            },
            Option.LMA_User_Plane_Address: {'address': v6},
            Option.Multicast_Mobility_Option: {'code': 2, 'data': bytes(range(8))},
            Option.Multicast_Acknowledgement_Option: {'code': 0, 'status': 1,
                                                      'data': bytes(range(4))},
            Option.LMA_Controlled_MAG_Parameters: {
                'suboptions': [
                    (LMAControlledMAGSuboption.Binding_Re_registration_Control,
                     {'start_time': 10, 'initial_retransmission': 2,
                      'max_retransmission': 30}),
                    (LMAControlledMAGSuboption.Heartbeat_Control,
                     {'interval': 60, 'retransmission_delay': 3,
                      'max_retransmissions': 5}),
                ],
            },
            Option.MAG_Multipath_Binding: {'att': 4, 'label': 2, 'bid': 3, 'bulk': True},
            Option.MAG_Identifier: {'subtype': 1, 'identifier': b'mag@example.com'},
            Option.Anchored_Prefix: {'prefix_length': 64, 'prefix': '2001:db8:4::'},
            Option.Local_Prefix: {'prefix_length': 64, 'prefix': '2001:db8:5::'},
            Option.Previous_MAAR: {'prefix_length': 64, 'maar': v6,
                                   'prefix': '2001:db8:6::'},
            Option.Serving_MAAR: {'address': v6},
            Option.DLIF_Link_Local_Address: {'address': 'fe80::2'},
            Option.DLIF_Link_Layer_Address: {'lla': b'\x00\x11\x22\x33\x44\x55'},
        }

        # the whole registry bar CGA Parameters, left out as the docstring says
        self.assertEqual(sorted([*cases, Option.CGA_Parameters]), sorted(Option))

        for code, args in cases.items():
            with self.subTest(option=code.name):
                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34',
                                           type=Packet.Binding_Refresh_Request,
                                           data={'options': [(code, args)]}))
                self.assertEqual(len(raw) % 8, 0)

                parsed = MH(io.BytesIO(raw), len(raw), extension=True).info
                option = parsed.options[code]
                self.assertNotIsInstance(option, UnassignedOption)
                self.assertEqual(option.type, code)

                rebuilt = bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                               checksum=parsed.chksum, data=parsed))
                self.assertEqual(rebuilt, raw)

    def test_mh_message_types_round_trip_byte_for_byte(self) -> None:
        """Every registered message type must survive a round trip."""
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.data import UnknownMessage
        from pcapkit.protocols.internet.mh.protocol import MH

        v6 = '2001:db8::1'

        # message types that carry mobility options, and the fields they add
        with_options = {
            Packet.Binding_Refresh_Request: {},
            Packet.Home_Test_Init: {'cookie': bytes(range(8))},
            Packet.Care_of_Test_Init: {'cookie': bytes(range(8))},
            Packet.Home_Test: {'nonce_index': 1, 'cookie': bytes(range(8)),
                               'token': bytes(range(8))},
            Packet.Care_of_Test: {'nonce_index': 1, 'cookie': bytes(range(8)),
                                  'token': bytes(range(8))},
            Packet.Binding_Update: {'seq': 9, 'ack': True, 'lifetime': 40},
            Packet.Binding_Acknowledgement: {'status': 0, 'seq': 9, 'lifetime': 40},
            Packet.Binding_Error: {'status': 1, 'home': v6},
            Packet.Fast_Binding_Update: {'seq': 9, 'ack': True, 'lifetime': 40},
            Packet.Fast_Binding_Acknowledgment: {'status': 0, 'seq': 9, 'lifetime': 40},
            Packet.Fast_Neighbor_Advertisement: {},
            Packet.Handover_Initiate_Message: {'seq': 3, 'assign': True, 'code': 0},
            Packet.Handover_Acknowledge_Message: {'seq': 3, 'buffer': True, 'code': 0},
            Packet.Home_Agent_Switch_Message: {'addresses': [v6, '2001:db8::2']},
            Packet.Heartbeat_Message: {'unsolicited': True, 'response': True, 'seq': 12345},
            Packet.Binding_Revocation_Message: {'br_type': 1, 'code': 2, 'seq': 77,
                                                'proxy': True, 'global_revocation': True},
            Packet.Localized_Routing_Initiation: {'seq': 4, 'lifetime': 600},
            Packet.Localized_Routing_Acknowledgment: {'seq': 4, 'unsolicited': True,
                                                      'status': 128, 'lifetime': 600},
            Packet.Update_Notification: {'seq': 5, 'reason': 2, 'ack': True,
                                         'retransmit': True},
            Packet.Update_Notification_Acknowledgement: {'seq': 5, 'status': 128},
            Packet.Flow_Binding_Message: {'fb_type': 2, 'seq': 6, 'code': 128},
            Packet.Subscription_Query: {'seq': 200},
            Packet.Subscription_Response: {'seq': 200, 'info': True},
        }
        # ... and the one whose body is opaque, so has nowhere to put an option
        opaque = {Packet.Experimental_Mobility_Header: {'data': bytes(range(10))}}

        self.assertEqual(sorted({**with_options, **opaque}), sorted(Packet))

        for code, args in with_options.items():
            with self.subTest(message=code.name):
                payload = dict(args)
                payload['options'] = [(Option.Alternate_Care_of_Address, {'address': v6})]

                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34', type=code,
                                           data=payload))
                self.assertEqual(len(raw) % 8, 0)

                parsed = MH(io.BytesIO(raw), len(raw), extension=True).info
                self.assertEqual(parsed.type, code)
                self.assertNotIsInstance(parsed, UnknownMessage)
                self.assertEqual(parsed.length, len(raw))

                rebuilt = bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                               checksum=parsed.chksum, data=parsed))
                self.assertEqual(rebuilt, raw)

        for code, args in opaque.items():
            with self.subTest(message=code.name):
                raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x12\x34', type=code, data=args))
                parsed = MH(io.BytesIO(raw), len(raw), extension=True).info
                rebuilt = bytes(MH.from_fields(next=parsed.next, type=parsed.type,
                                               checksum=parsed.chksum, data=parsed))
                self.assertEqual(rebuilt, raw)

    def test_mh_two_form_messages_switch_on_their_inner_type(self) -> None:
        """Binding revocation and flow binding each carry two forms under one type.

        Neither is distinguished by the Mobility Header type, so the octet after
        the inner type field means different things in the two forms and draws from
        a different registry in each. Reading it against the wrong registry yields
        a plausible-looking wrong name rather than an error, so both forms are
        pinned.
        """
        from pcapkit.const.mh.binding_revocation import BindingRevocation
        from pcapkit.const.mh.fb_ack_status import FlowBindingACKStatus
        from pcapkit.const.mh.fb_indication_trigger import FlowBindingIndicationTrigger
        from pcapkit.const.mh.fb_type import FlowBindingType
        from pcapkit.const.mh.packet import Packet
        from pcapkit.const.mh.revocation_status_code import RevocationStatusCode
        from pcapkit.const.mh.revocation_trigger import RevocationTrigger
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.mh.protocol import MH

        def build(packet_type, payload):
            payload = dict(payload, options=[])
            raw = bytes(MH.from_fields(next=TransType.UDP, checksum=b'\x00\x00',
                                       type=packet_type, data=payload))
            return raw, MH(io.BytesIO(raw), len(raw), extension=True).info

        # a revocation indication reads its octet as a trigger ...
        raw, bri = build(Packet.Binding_Revocation_Message,
                         {'br_type': BindingRevocation.Binding_Revocation_Indication,
                          'code': RevocationTrigger.Per_Peer_Policy, 'seq': 1,
                          'proxy': True})
        self.assertEqual(bri.br_type, BindingRevocation.Binding_Revocation_Indication)
        self.assertEqual(bri.code, RevocationTrigger.Per_Peer_Policy)
        self.assertIsInstance(bri.code, RevocationTrigger)
        self.assertTrue(bri.proxy)
        self.assertEqual(
            bytes(MH.from_fields(next=bri.next, type=bri.type, checksum=bri.chksum, data=bri)), raw)

        # ... and an acknowledgement reads the same octet as a status code
        raw, bra = build(Packet.Binding_Revocation_Message,
                         {'br_type': BindingRevocation.Binding_Revocation_Acknowledgement,
                          'code': RevocationStatusCode.Binding_Does_NOT_Exist, 'seq': 1})
        self.assertEqual(bra.code, RevocationStatusCode.Binding_Does_NOT_Exist)
        self.assertIsInstance(bra.code, RevocationStatusCode)
        self.assertEqual(
            bytes(MH.from_fields(next=bra.next, type=bra.type, checksum=bra.chksum, data=bra)), raw)

        # the flow binding message does the same, one registry apart
        raw, fbi = build(Packet.Flow_Binding_Message,
                         {'fb_type': FlowBindingType.Indication,
                          'code': FlowBindingIndicationTrigger.Administrative_Reason,
                          'ack': True, 'seq': 2})
        self.assertEqual(fbi.code, FlowBindingIndicationTrigger.Administrative_Reason)
        self.assertIsInstance(fbi.code, FlowBindingIndicationTrigger)
        self.assertTrue(fbi.ack)
        self.assertEqual(
            bytes(MH.from_fields(next=fbi.next, type=fbi.type, checksum=fbi.chksum, data=fbi)), raw)

        raw, fba = build(Packet.Flow_Binding_Message,
                         {'fb_type': FlowBindingType.Acknowledgement,
                          'code': FlowBindingACKStatus.Action_NOT_Authorized, 'seq': 2})
        self.assertEqual(fba.code, FlowBindingACKStatus.Action_NOT_Authorized)
        self.assertIsInstance(fba.code, FlowBindingACKStatus)
        self.assertEqual(
            bytes(MH.from_fields(next=fba.next, type=fba.type, checksum=fba.chksum, data=fba)), raw)

    def test_mh_word_counted_option_lengths_are_not_octet_counts(self) -> None:
        """The two multicast options of :rfc:`7411` count 32-bit words.

        Their length field is in words rather than octets, and excludes the option
        code and status octets as well as the type and length ones, so the option
        occupies ``4 + length * 4`` octets. Treating the field as the usual octet
        count would under-read the payload by a factor of four.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(MH)

        payload = bytes(range(12))
        schema = proto._make_opt_mcast(  # type: ignore[arg-type]
            Option.Multicast_Mobility_Option, code=2, data=payload)
        self.assertEqual(schema.length, 3)                 # 12 octets == 3 words
        self.assertEqual(len(schema.pack()), 16)           # 4 + 12

        data = proto._read_opt_mcast(schema, options=None)  # type: ignore[arg-type]
        self.assertEqual(data.length, 16)                  # the true octet count
        self.assertEqual(data.data.data, payload)          # parsed as Raw (#2937)

        # a payload that is not a whole number of words cannot be described at all
        with self.assertRaises(ProtocolError):
            proto._make_opt_mcast(Option.Multicast_Mobility_Option,  # type: ignore[arg-type]
                                  code=2, data=b'\x00\x01\x02')

        ack = proto._make_opt_mcast_ack(  # type: ignore[arg-type]
            Option.Multicast_Acknowledgement_Option, code=0, status=1, data=payload)
        self.assertEqual(ack.length, 3)
        self.assertEqual(
            proto._read_opt_mcast_ack(ack, options=None).length, 16)  # type: ignore[arg-type]

    def test_mh_length_derived_addresses_pick_their_family(self) -> None:
        """Three fields carry an address whose family only the length reveals.

        The binding identifier option, the local mobility anchor address option and
        the target care-of address sub-option each carry an IPv4 or an IPv6 address
        with no flag saying which, so the option length is the only thing to branch
        on. The delegated mobile network prefix option is the exception that *does*
        carry a flag, and is checked here alongside so the two shapes stay distinct.
        """
        import ipaddress

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        for address, expected in (('198.51.100.7', 8), ('2001:db8::1', 20)):
            with self.subTest(option='bid', address=address):
                schema = proto._make_opt_bid(  # type: ignore[arg-type]
                    Option.Binding_Identifier, bid=1, address=address)
                self.assertEqual(schema.length, expected)
                data = proto._read_opt_bid(schema, options=None)  # type: ignore[arg-type]
                self.assertEqual(data.address, ipaddress.ip_address(address))

        # no address at all is a length of 4, and comes back as ``None``
        bare = proto._make_opt_bid(Option.Binding_Identifier, bid=1)  # type: ignore[arg-type]
        self.assertEqual(bare.length, 4)
        self.assertIsNone(proto._read_opt_bid(bare, options=None).address)  # type: ignore[arg-type]

        for address, expected in (('198.51.100.7', 6), ('2001:db8::1', 18)):
            with self.subTest(option='lmaa', address=address):
                schema = proto._make_opt_lmaa(  # type: ignore[arg-type]
                    Option.Local_Mobility_Anchor_Address_Option, address=address)
                self.assertEqual(schema.length, expected)
                data = proto._read_opt_lmaa(schema, options=None)  # type: ignore[arg-type]
                self.assertEqual(data.address, ipaddress.ip_address(address))

        # the LMA user-plane address may be absent entirely, which is how a mobile
        # access gateway names a transport without naming an address
        empty = proto._make_opt_lma_up(Option.LMA_User_Plane_Address)  # type: ignore[arg-type]
        self.assertEqual(empty.length, 2)
        self.assertIsNone(
            proto._read_opt_lma_up(empty, options=None).address)  # type: ignore[arg-type]

        # the delegated prefix option carries a flag, so the flag drives the width
        for prefix, expected, ipv4 in (('198.51.100.0', 6, True),
                                       ('2001:db8:3::', 18, False)):
            with self.subTest(option='dmnp', prefix=prefix):
                schema = proto._make_opt_dmnp(  # type: ignore[arg-type]
                    Option.Delegated_Mobile_Network_Prefix, prefix_length=24 if ipv4 else 56,
                    prefix=prefix)
                self.assertEqual(schema.length, expected)
                self.assertEqual(bool(schema.flags['V']), ipv4)
                data = proto._read_opt_dmnp(schema, options=None)  # type: ignore[arg-type]
                self.assertEqual(data.ipv4, ipv4)
                self.assertEqual(data.prefix, ipaddress.ip_address(prefix))

    def test_mh_length_derived_addresses_reject_a_bool(self) -> None:
        """A :obj:`bool` address must not be silently sized and emitted. See #508.

        The options of the test above derive their length from the address
        family, so the maker converts the argument *itself*, ahead of the
        schema; a bare :func:`ipaddress.ip_address` would turn ``True`` into
        ``0.0.0.1`` and pack it silently, out of reach of #500's guard in
        :meth:`~pcapkit.corekit.fields.ipaddress._IPAddressField.pre_process`.

        ``_make_opt_dmnp`` uses an IPv4-valid ``prefix_length``: at the default
        64 the *prefix length* range check rejects the bool, which reads as a
        guard but is not one.
        """
        import ipaddress

        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError, FieldValueError

        proto = object.__new__(MH)

        sites = [
            ('bid', lambda value: proto._make_opt_bid(  # type: ignore[arg-type]
                Option.Binding_Identifier, bid=1, address=value)),
            ('lmaa', lambda value: proto._make_opt_lmaa(  # type: ignore[arg-type]
                Option.Local_Mobility_Anchor_Address_Option, address=value)),
            ('lma_up', lambda value: proto._make_opt_lma_up(  # type: ignore[arg-type]
                Option.LMA_User_Plane_Address, address=value)),
            ('tcoa', lambda value: proto._make_fid_suboption(  # type: ignore[arg-type]
                FlowIDSuboption.Target_Care_of_Address, address=value)),
            ('dmnp', lambda value: proto._make_opt_dmnp(  # type: ignore[arg-type]
                Option.Delegated_Mobile_Network_Prefix, prefix_length=24, prefix=value)),
        ]

        for name, make in sites:
            for value in (True, False):
                with self.subTest(option=name, value=value):
                    with self.assertRaises(FieldValueError) as context:
                        make(value)
                    self.assertIsInstance(context.exception, BaseError)
                    self.assertIn('must not be a bool', str(context.exception))
                    self.assertIn(f'int({value!r})', str(context.exception))

        # the escape hatch the message points at: int(True) is 1, which is a
        # legitimate -- if unusual -- IPv4 address, and sizes as one
        schema = proto._make_opt_lmaa(  # type: ignore[arg-type]
            Option.Local_Mobility_Anchor_Address_Option, address=int(True))
        self.assertEqual(schema.length, 6)
        self.assertEqual(schema.address, ipaddress.ip_address('0.0.0.1'))

        # and a malformed address is an in-library error rather than
        # ipaddress's own bare ValueError, which ``except BaseError`` cannot catch
        with self.assertRaises(FieldValueError) as context:
            proto._make_opt_bid(Option.Binding_Identifier,  # type: ignore[arg-type]
                                bid=1, address='nonsense')
        self.assertIsInstance(context.exception, BaseError)
        self.assertIn('does not appear to be an IPv4 or IPv6 address',
                      str(context.exception))

    def test_mh_bool_is_refused_for_a_code_field_wider_than_one_bit(self) -> None:
        """A :obj:`bool` is refused for a code field as for a number field.

        A number field wider than one bit, such as ``NonceIndicesOption.home``,
        refuses a :obj:`bool` through ``Protocol._make_uint`` (#2614). A code
        field does too, through ``Protocol._make_index``, rather than packing
        ``True`` as ``1``: ``BindingRevocationMessage.code`` is a
        :class:`~pcapkit.corekit.fields.misc.SwitchField` whose branches are
        one-octet EnumFields (#2594, #2617).
        """
        from pcapkit.const.mh.binding_revocation import BindingRevocation
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(MH)

        for flag in (True, False):
            with self.subTest(home=flag), self.assertRaises(ProtocolError):
                proto._make_opt_ni(Option.Nonce_Indices, home=flag)  # type: ignore[arg-type]
        self.assertEqual(
            proto._make_opt_ni(Option.Nonce_Indices, home=1).pack(),  # type: ignore[arg-type]
            bytes.fromhex('040400010000'))

        # a code field, through a SwitchField whose branches are EnumFields
        for br_type in (BindingRevocation.Binding_Revocation_Indication,
                        BindingRevocation.Binding_Revocation_Acknowledgement):
            for flag in (True, False):
                with self.subTest(br_type=br_type, code=flag), self.assertRaises(ProtocolError):
                    proto._make_msg_brm(br_type=br_type, code=flag, seq=1)  # type: ignore[arg-type]
        self.assertEqual(
            proto._make_msg_brm(  # type: ignore[arg-type]
                br_type=BindingRevocation.Binding_Revocation_Indication,
                code=1, seq=1).pack(),
            bytes.fromhex('010100010000'))

    def test_mh_dmnp_prefix_length_is_checked_against_its_field(self) -> None:
        """The prefix length is held to its 8-bit field, whatever the family.

        :rfc:`7148#section-4.1` has no prefix length past the address discarded,
        and the reader keeps one as captured, so the maker writes it too rather
        than refusing what parses (#2684). A :obj:`bool` prefix is still refused
        before it can pick a family (#508).
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)

        # past the address but inside the field: written, the length by family
        for prefix, prefix_length, length in (('198.51.100.0', 33, 6), ('198.51.100.0', 255, 6),
                                              ('2001:db8:3::', 129, 18)):
            with self.subTest(prefix=prefix, prefix_length=prefix_length):
                schema = proto._make_opt_dmnp(  # type: ignore[arg-type]
                    Option.Delegated_Mobile_Network_Prefix,
                    prefix_length=prefix_length, prefix=prefix)
                self.assertEqual((schema.length, schema.prefix_length), (length, prefix_length))

        # past the field: refused, naming the prefix length
        for prefix in ('198.51.100.0', '2001:db8:3::'):
            with self.subTest(prefix=prefix, prefix_length=256):
                with self.assertRaisesRegex(ProtocolError, 'invalid prefix length: 256'):
                    proto._make_opt_dmnp(  # type: ignore[arg-type]
                        Option.Delegated_Mobile_Network_Prefix, prefix_length=256, prefix=prefix)

        with self.assertRaisesRegex(BaseError, 'invalid mobile network prefix'):
            proto._make_opt_dmnp(  # type: ignore[arg-type]
                Option.Delegated_Mobile_Network_Prefix, prefix_length=24, prefix=True)

    def test_mh_bid_rejects_an_out_of_range_binding_priority(self) -> None:
        """``BID-PRI`` is a 7-bit field, so ``0x80`` cannot be packed.

        In the same maker as #508's care-of-address conversion, and immediately
        above it, so it is worth pinning that the conversion does not move the
        check out from under a valid input.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)

        with self.assertRaises(ProtocolError) as context:
            proto._make_opt_bid(Option.Binding_Identifier,  # type: ignore[arg-type]
                                bid=1, bid_pri=0x80)
        self.assertIsInstance(context.exception, BaseError)
        self.assertIn('invalid binding priority: 128', str(context.exception))

        # 0x7F is the largest value that fits, and it takes an address
        schema = proto._make_opt_bid(Option.Binding_Identifier,  # type: ignore[arg-type]
                                     bid=1, bid_pri=0x7F, address='198.51.100.7')
        self.assertEqual(schema.flags['BID_PRI'], 0x7F)
        self.assertEqual(schema.length, 8)

    def test_mh_lmaa_rejects_a_bytes_address_of_the_wrong_width(self) -> None:
        """A ``bytes`` address must be 4 or 16 octets before the conversion sees it.

        This check sits directly above #508's conversion and is the reason a short
        ``bytes`` value gets a ``ProtocolError`` naming the address rather than
        whatever :mod:`ipaddress` would have said about it.
        """
        import ipaddress

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)

        for address in (b'\x00' * 3, b'\x00' * 5, b'\x00' * 15, b''):
            with self.subTest(address=address):
                with self.assertRaises(ProtocolError) as context:
                    proto._make_opt_lmaa(  # type: ignore[arg-type]
                        Option.Local_Mobility_Anchor_Address_Option, address=address)
                self.assertIsInstance(context.exception, BaseError)
                self.assertIn('invalid address', str(context.exception))

        # the two accepted widths pick the family, and so the option length
        for address, length, expected in (
            (b'\xc6\x33\x64\x07', 6, ipaddress.IPv4Address('198.51.100.7')),
            (bytes.fromhex('20010db8' + '00' * 10 + '0001'), 18,
             ipaddress.IPv6Address('2001:db8::1')),
        ):
            with self.subTest(address=address):
                schema = proto._make_opt_lmaa(  # type: ignore[arg-type]
                    Option.Local_Mobility_Anchor_Address_Option, address=address)
                self.assertEqual(schema.length, length)
                self.assertEqual(schema.address, expected)

    def test_mh_lmaa_code_follows_the_address_family(self) -> None:
        """The LMAA code is the one :rfc:`5949#section-6.2.2` gives the family. See #2280.

        The maker derives the length from the address, but the code defaulted
        to ``IPv6_LMAA`` regardless, so ``address='10.0.0.1'`` packed
        ``290601000a000001``: an IPv4 length with the IPv6 code.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH, LMAAddressCode
        from pcapkit.protocols.internet.mh.schema import LMAAddressOption
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)
        lmaa = Option.Local_Mobility_Anchor_Address_Option

        for address, octets in (
            ('10.0.0.1', '290602000a000001'),
            ('2001:db8::1', '291201' '00' '20010db8' + '00' * 10 + '0001'),
        ):
            with self.subTest(address=address, code='derived'):
                schema = proto._make_opt_lmaa(lmaa, address=address)  # type: ignore[arg-type]
                self.assertEqual(schema.pack().hex(), octets)
            with self.subTest(address=address, code='explicit, matching'):
                code = LMAAddressCode.IPv4_LMAA if '.' in address else LMAAddressCode.IPv6_LMAA
                schema = proto._make_opt_lmaa(lmaa, address=address, code=code)  # type: ignore[arg-type]
                self.assertEqual(schema.pack().hex(), octets)
            with self.subTest(address=address, code='explicit, matching, by name'):
                # #2280: a code name resolves against LMAAddressCode, through
                # resolve_index since the maker refuses a name (#2594).
                name = 'IPv4_LMAA' if '.' in address else 'IPv6_LMAA'
                code = MH.resolve_index(name, namespace=LMAAddressCode)
                schema = proto._make_opt_lmaa(lmaa, address=address, code=code)  # type: ignore[arg-type]
                self.assertEqual(schema.pack().hex(), octets)

        for address, code in (('10.0.0.1', LMAAddressCode.IPv6_LMAA),
                              ('2001:db8::1', LMAAddressCode.IPv4_LMAA),
                              ('10.0.0.1', LMAAddressCode.Reserved)):
            with self.subTest(address=address, code=code):
                with self.assertRaises(ProtocolError) as context:
                    proto._make_opt_lmaa(lmaa, address=address, code=code)  # type: ignore[arg-type]
                self.assertIsInstance(context.exception, BaseError)
                self.assertIn(f'invalid code: code does not match address family: {int(code)}',
                              str(context.exception))

        for address, name in (('10.0.0.1', 'IPv6_LMAA'), ('2001:db8::1', 'IPv4_LMAA')):
            with self.subTest(address=address, code=name):
                code = MH.resolve_index(name, namespace=LMAAddressCode)
                with self.assertRaises(ProtocolError) as context:
                    proto._make_opt_lmaa(lmaa, address=address, code=code)  # type: ignore[arg-type]
                self.assertIsInstance(context.exception, BaseError)
                self.assertIn('invalid code: code does not match address family:',
                              str(context.exception))

        # a captured mismatch is data, not a request, so it rebuilds as read
        captured = bytes.fromhex('290601000a000001')
        data = proto._read_opt_lmaa(  # type: ignore[arg-type]
            LMAAddressOption.unpack(captured), options=None)
        self.assertEqual(data.code, LMAAddressCode.IPv6_LMAA)
        rebuilt = proto._make_opt_lmaa(lmaa, data)  # type: ignore[arg-type]
        self.assertEqual(rebuilt.pack(), captured)

    def test_mh_target_careof_address_suboption_round_trips_both_families(self) -> None:
        """The sub-option length is derived from the family, so both widths need pinning.

        ``_make_fid_suboption`` is one of #508's sites and the only one reached
        through the sub-option dispatcher rather than an option maker, so its
        legitimate output is worth asserting byte for byte alongside the bool
        rejection.
        """
        import ipaddress

        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        # type, length, the two reserved octets, then the address
        for address, length, packed in (
            ('198.51.100.7', 6, '05060000' 'c6336407'),
            ('2001:db8::1', 18, '05120000' '20010db8' + '00' * 10 + '0001'),
        ):
            with self.subTest(address=address):
                schema = proto._make_fid_suboption(  # type: ignore[arg-type]
                    FlowIDSuboption.Target_Care_of_Address, address=address)
                self.assertEqual(schema.length, length)
                self.assertEqual(schema.address, ipaddress.ip_address(address))
                self.assertEqual(schema.pack().hex(), packed)

        # the documented default is an IPv6 unspecified address
        default = proto._make_fid_suboption(  # type: ignore[arg-type]
            FlowIDSuboption.Target_Care_of_Address)
        self.assertEqual(default.length, 18)
        self.assertEqual(default.address, ipaddress.IPv6Address('::'))

    def test_mh_fid_suboption_takes_an_unassigned_suboption_from_its_data_model(self) -> None:
        """The ``option is not None`` path of the unassigned sub-option branch.

        The same maker that carries #508's target care-of conversion ends in a
        catch-all for sub-option types the library does not model, and this
        exercises that catch-all's data-model path.
        """
        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.protocols.internet.mh.data import \
            UnassignedFlowIdentificationSuboption as Data_Unassigned
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        code = FlowIDSuboption(200)

        schema = proto._make_fid_suboption(  # type: ignore[arg-type]
            code, Data_Unassigned(type=code, length=3, data=b'\xde\xad\xbe'))
        self.assertEqual(schema.length, 3)
        self.assertEqual(schema.data, b'\xde\xad\xbe')

        # and the keyword path, for contrast
        self.assertEqual(
            proto._make_fid_suboption(code, data=b'\xde\xad\xbe').pack(),  # type: ignore[arg-type]
            schema.pack())

    def test_mh_mn_id_option_length_matches_packed_octets(self) -> None:
        """The MN-ID option's declared length must count what actually gets packed.

        This guards against ``_make_opt_mn_id`` sizing the identifier from the
        *Python type* of the ``identifier`` argument rather than from
        ``subtype_val``, which is what actually selects the wire format (see
        ``mn_id_selector``). For the ``IPv6_Address`` subtype -- the method's own
        default -- the schema always packs a fixed 16-octet address
        (:class:`~pcapkit.corekit.fields.ipaddress.IPv6AddressField` ignores any
        declared length entirely), so sized by type, a ``str`` or ``int``
        identifier, including the no-argument default, declares a ``length`` that
        disagrees with what is actually packed: ``len(packed) != length + 2``.
        See #448.
        """
        import ipaddress

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)

        # every documented ``identifier`` type, against the subtype that sizing
        # by type gets wrong for most of them -- including the method's own
        # default, ``str``.
        cases = (
            ('default (no identifier)', {}),
            ("str '::'", {'identifier': '::'}),
            ("str '2001:db8::1'", {'identifier': '2001:db8::1'}),
            ('int 0x1234', {'identifier': 0x1234}),
            ('bytes (16-octet packed form)',
             {'identifier': ipaddress.IPv6Address('2001:db8::1').packed}),
            ('IPv6Address', {'identifier': ipaddress.ip_address('2001:db8::1')}),
        )
        for label, kwargs in cases:
            with self.subTest(label):
                schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
                    Option.MN_ID_OPTION_TYPE, **kwargs)
                self.assertEqual(schema.length, 17)
                self.assertEqual(len(schema.pack()), schema.length + 2)

    def test_mh_mn_id_option_converts_int_identifier_per_subtype(self) -> None:
        """An ``int`` identifier converts to each subtype's own wire form.

        For every ``BytesField`` subtype,
        ``id_len = math.ceil(identifier.bit_length() / 8)`` is the right,
        non-arbitrary width, self-consistent with the declared ``length`` by
        construction, and ``_make_opt_mn_id`` converts ``identifier`` to those
        octets via :meth:`int.to_bytes` before handing it to the schema.
        ``NAI`` has no such width: its field is a ``StringField``, and NAI is
        text, not a number. This guards against sizing an ``int`` identifier
        from that width without converting it -- ``BytesField`` then receives
        the ``int`` itself, and ``struct.pack()`` cannot do anything with that
        (#467) -- and against rejecting ``int`` outright for every subtype but
        ``IPv6_Address``, the shape of 9b26fa387. See #467, #468.
        """
        import io

        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh.schema import \
            MNIDOption as Schema_MNIDOption
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)

        # every ``BytesField`` subtype (c.f. ``mn_id_selector``'s fallback
        # ``return BytesField(length=pkt['length'] - 1)``) converts an ``int``
        # to its own minimal big-endian octets, at least one -- tested through
        # the maker itself, not a hand-built schema with a self-consistent
        # ``length`` the maker would never produce, and round-tripped through
        # the wire (packed, then unpacked back into a fresh schema), not just
        # packed once and trusted.
        cases = (
            (0x1234, 2, b'\x12\x34'),
            (0x0, 1, b'\x00'),  # bit_length() is 0 for 0 itself; floored at 1
            (0x1, 1, b'\x01'),
            (0xff, 1, b'\xff'),
            (0x100000000, 5, b'\x01\x00\x00\x00\x00'),
        )
        for subtype in ('IMSI', 'P_TMSI', 'EUI_48_address', 'EUI_64_address',
                        'GUTI', 'DUID'):
            for identifier, id_len, octets in cases:
                with self.subTest(subtype=subtype, identifier=hex(identifier)):
                    schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=getattr(MNIDSubtype, subtype),
                        identifier=identifier)
                    self.assertEqual(schema.length, 1 + id_len)
                    self.assertEqual(schema.identifier, octets)
                    packed = schema.pack()
                    self.assertEqual(len(packed), schema.length + 2)

                    unpacked = Schema_MNIDOption.unpack(io.BytesIO(packed), len(packed), {})
                    self.assertEqual(unpacked.identifier, octets)

        # ``NAI`` is the one subtype with no non-arbitrary int-to-wire mapping
        # -- its field is text (RFC 4283's ``user@realm``), not a number -- so
        # an ``int`` is rejected there, with a message naming the
        # decimal-string alternative, which is itself checked to actually work.
        with self.assertRaises(ProtocolError) as ctx:
            proto._make_opt_mn_id(  # type: ignore[arg-type]
                Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.NAI, identifier=0x1234)
        self.assertIn('str(4660)', str(ctx.exception))
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.NAI, identifier=str(0x1234))
        self.assertEqual(schema.pack()[3:].decode(), '4660')

        # a negative ``int`` has no wire form under any subtype, and each one
        # fails differently on its own: ``int.to_bytes()`` raises a bare
        # ``OverflowError`` and ``ipaddress.IPv6Address`` an
        # ``AddressValueError`` -- itself a bare ``ValueError``. So the guard
        # sits before the subtype dispatch rather than inside the ``int``
        # branch, and ``IPv6_Address`` is covered here too: a guard only inside
        # that branch, which the ``IPv6_Address`` dispatch never reaches, leaves
        # ``identifier=-5, subtype=IPv6_Address`` leaking
        # ``AddressValueError: -5 (< 0) is not permitted as an IPv6 address``
        # out of the very handler that exists to stop bare stdlib exceptions
        # escaping. Confirmed to fail against such a guard.
        for subtype in ('NAI', 'IPv6_Address', 'IMSI', 'P_TMSI',
                        'EUI_48_address', 'EUI_64_address', 'GUTI', 'DUID'):
            with self.subTest(subtype=subtype, identifier=-5):
                with self.assertRaises(BaseError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=getattr(MNIDSubtype, subtype),
                        identifier=-5)
                self.assertIsInstance(ctx.exception, BaseError)

        # for the ``IPv6_Address`` subtype, an ``int`` identifier converts to
        # its fixed 16-octet wire form via :class:`ipaddress.IPv6Address`,
        # which both converts and validates (#448).
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IPv6_Address, identifier=0x1234)
        self.assertEqual(schema.length, 17)
        self.assertEqual(len(schema.pack()), schema.length + 2)

        # ``IPv6_Address`` is the one subtype with an *upper* bound as well, and it
        # is checked on both sides of the boundary rather than at some large value,
        # since a probe that stops at ``2**128 - 1`` sits exactly one below where
        # the answer changes. Above the
        # bound ``ipaddress.IPv6Address`` raises ``AddressValueError`` -- a bare
        # ``ValueError`` -- so it must be rejected in-library instead. The bound is
        # subtype-dependent: the ``BytesField`` subtypes have no ceiling and simply
        # produce more octets, which is asserted here too so that a future guard
        # cannot be hoisted to cover them by mistake.
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IPv6_Address,
            identifier=2 ** 128 - 1)
        self.assertEqual(schema.length, 17)
        for identifier in (2 ** 128, 2 ** 140):
            with self.subTest(subtype='IPv6_Address', identifier=identifier):
                with self.assertRaises(ProtocolError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IPv6_Address,
                        identifier=identifier)
                self.assertIn('below 2**128', str(ctx.exception))
        for subtype in ('IMSI', 'P_TMSI', 'EUI_48_address', 'EUI_64_address',
                        'GUTI', 'DUID'):
            for identifier, id_len in ((2 ** 128, 17), (2 ** 140, 18)):
                with self.subTest(subtype=subtype, identifier=identifier):
                    schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE,
                        subtype=getattr(MNIDSubtype, subtype), identifier=identifier)
                    self.assertEqual(schema.length, 1 + id_len)
                    self.assertEqual(len(schema.pack()), schema.length + 2)

        # 0 fits the one-octet Subtype but no ``MNIDSubtype`` member holds it, so
        # it is written as given and falls back to the generic ``BytesField``
        # (#2594); a negative value and anything above 255 do not fit it, and
        # are refused rather than written wrapped (#2614).
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=0, identifier=0x1234)
        self.assertEqual(schema.length, 3)
        self.assertEqual(len(schema.pack()), schema.length + 2)
        for subtype in (-1, 300, 999):
            with self.subTest(subtype=subtype, identifier=0x1234):
                with self.assertRaises(ProtocolError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=subtype, identifier=0x1234)
                self.assertEqual(str(ctx.exception), f'MH: invalid MN-ID subtype: {subtype}')
        for subtype in (0, -1, 300, 999):
            with self.subTest(subtype=subtype, identifier=-5):
                with self.assertRaises(BaseError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=subtype, identifier=-5)
                self.assertIsInstance(ctx.exception, BaseError)

    def test_mh_mn_id_option_rejects_wrong_type_identifier_per_subtype(self) -> None:
        """Every MN-ID subtype rejects the *other* documented type in-library.

        ``_make_opt_mn_id`` annotates ``identifier`` as
        ``bytes | str | IPv6Address | int``, and #467/#468 (see
        ``test_mh_mn_id_option_converts_int_identifier_per_subtype`` above)
        closed the ``int`` half of that union. But each subtype's field
        (c.f. ``mn_id_selector``) accepts exactly *one* of ``bytes``/``str``
        -- a ``StringField`` for ``NAI``, a ``BytesField`` for the other six
        -- so this guards against handing the wrong one, or a value of
        neither type, leaking a bare stdlib exception instead of an in-library
        one:

        * ``bytes``/list/dict for ``NAI`` -- ``AttributeError`` (``StringField``
          calls ``identifier.encode(...)`` to pack)
        * ``str``/list/dict for the six octet subtypes -- ``struct.error``
          (struct's ``s`` format demands a bytes object)
        * anything without ``__len__`` (``float``, ``None``, an
          :class:`~ipaddress.IPv6Address`) for any of the seven --
          ``TypeError: object of type '...' has no len()``
        * anything :class:`ipaddress.IPv6Address` itself cannot parse, for
          ``IPv6_Address`` -- ``ipaddress.AddressValueError``, itself a bare
          ``ValueError``

        Every one of those must become a ``ProtocolError`` naming the subtype
        and the type it actually accepts. See #469.
        """
        from ipaddress import IPv6Address

        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        proto = object.__new__(MH)

        octet_subtypes = ('IMSI', 'P_TMSI', 'EUI_48_address', 'EUI_64_address',
                           'GUTI', 'DUID')

        # values that are the *wrong* type for every subtype below -- none of
        # bytes, str, an IPv6Address instance, a float, None, a list, or a
        # dict is what any of these subtypes' fields can hold except the one
        # matching type tested separately further down.
        wrong_for_nai = (b'\x01\x02', [1, 2], {'a': 1}, IPv6Address('::1'), 1.5, None, b'')
        wrong_for_octets = ('user@realm', [1, 2], {'a': 1}, IPv6Address('::1'), 1.5, None, '', memoryview(b'\x01\x02'))
        wrong_for_ipv6 = (b'\x01\x02', 'user@realm', [1, 2], {'a': 1}, 1.5, None, b'',
                          bytearray(b'\x00' * 16), memoryview(b'\x00' * 16))

        for value in wrong_for_nai:
            with self.subTest(subtype='NAI', identifier=value):
                with self.assertRaises(BaseError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.NAI, identifier=value)
                self.assertIsInstance(ctx.exception, ProtocolError)
                self.assertIn('NAI', str(ctx.exception))
                self.assertIn('str', str(ctx.exception))

        for subtype in octet_subtypes:
            for value in wrong_for_octets:
                with self.subTest(subtype=subtype, identifier=value):
                    with self.assertRaises(BaseError) as ctx:
                        proto._make_opt_mn_id(  # type: ignore[arg-type]
                            Option.MN_ID_OPTION_TYPE, subtype=getattr(MNIDSubtype, subtype),
                            identifier=value)
                    self.assertIsInstance(ctx.exception, ProtocolError)
                    self.assertIn('bytes', str(ctx.exception))

        for value in wrong_for_ipv6:
            with self.subTest(subtype='IPv6_Address', identifier=value):
                with self.assertRaises(BaseError) as ctx:
                    proto._make_opt_mn_id(  # type: ignore[arg-type]
                        Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IPv6_Address,
                        identifier=value)
                self.assertIsInstance(ctx.exception, ProtocolError)
                self.assertIn('IPv6_Address', str(ctx.exception))

        # the matching type, including the empty-value boundary, works for
        # every subtype -- the guard must reject the wrong type, not tighten
        # what is valid.
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.NAI, identifier='')
        self.assertEqual(schema.length, 1)
        self.assertEqual(len(schema.pack()), schema.length + 2)

        for subtype in octet_subtypes:
            with self.subTest(subtype=subtype, identifier=b''):
                schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
                    Option.MN_ID_OPTION_TYPE, subtype=getattr(MNIDSubtype, subtype),
                    identifier=b'')
                self.assertEqual(schema.length, 1)
                self.assertEqual(len(schema.pack()), schema.length + 2)

            # ``bytearray`` is accepted alongside ``bytes`` for the six octet
            # subtypes: unlike every value in ``wrong_for_octets`` above, it
            # already round-trips correctly through
            # ``struct.pack('Ns', ...)`` (measured separately), so rejecting
            # it would tighten behaviour that was never broken. ``memoryview``
            # looks equally bytes-like but does *not* survive that same pack
            # call, so it stays in ``wrong_for_octets`` above rather than
            # being let through to leak a bare ``struct.error`` anyway.
            with self.subTest(subtype=subtype, identifier='bytearray'):
                schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
                    Option.MN_ID_OPTION_TYPE, subtype=getattr(MNIDSubtype, subtype),
                    identifier=bytearray(b'\x01\x02'))
                self.assertEqual(schema.identifier, bytearray(b'\x01\x02'))
                self.assertEqual(schema.pack()[3:], b'\x01\x02')

        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IPv6_Address,
            identifier=IPv6Address('2001:db8::1'))
        self.assertEqual(schema.length, 17)
        self.assertEqual(len(schema.pack()), schema.length + 2)

    def test_mh_mn_id_option_rejects_a_bool_identifier_for_every_subtype(self) -> None:
        """A ``bool`` identifier is a caller mistake, not a one-octet integer.

        ``bool`` is an :class:`int` subclass, so unguarded, ``True``/``False``
        fall through to the #468 int-conversion path and silently produce a
        plausible-looking wire form -- ``IPv6Address(1)``, that is ``::1``, for
        ``IPv6_Address``, and a one-octet identifier for the ``BytesField``
        subtypes (#469). Refused for every subtype, before the subtype
        dispatch, so neither numeric path can reach it. A caller who genuinely
        wants the integer passes ``int(flag)``, which the message says.
        """
        from pcapkit.const.mh.mn_id_subtype import MNIDSubtype
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(MH)
        for subtype in ('NAI', 'IPv6_Address', 'IMSI', 'P_TMSI',
                        'EUI_48_address', 'EUI_64_address', 'GUTI', 'DUID'):
            for identifier in (True, False):
                with self.subTest(subtype=subtype, identifier=identifier):
                    with self.assertRaises(ProtocolError) as ctx:
                        proto._make_opt_mn_id(  # type: ignore[arg-type]
                            Option.MN_ID_OPTION_TYPE,
                            subtype=getattr(MNIDSubtype, subtype),
                            identifier=identifier)
                    self.assertIn('must not be a bool', str(ctx.exception))

        # ``int(flag)`` is the documented escape hatch and converts.
        schema = proto._make_opt_mn_id(  # type: ignore[arg-type]
            Option.MN_ID_OPTION_TYPE, subtype=MNIDSubtype.IMSI,
            identifier=int(True))
        self.assertEqual(schema.identifier, b'\x01')

    def test_mh_redirect_option_rejects_contradictory_flags(self) -> None:
        """:rfc:`6463#section-4.2` allows exactly one of the ``K`` and ``N`` flags.

        Both set, or both clear, is read by the flags and warned of (#3271), and a
        length the addresses they give disagree with is the option list's to report
        (#3259), so a parse warns once of each.
        """
        import warnings

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.internet.mh.schema import RedirectOption
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = object.__new__(MH)

        # a direct call writes the length the addresses given take
        neither = proto._make_opt_redirect(Option.Redirect_Mobility_Option)  # type: ignore[arg-type]
        both = proto._make_opt_redirect(  # type: ignore[arg-type]
            Option.Redirect_Mobility_Option, ipv6='2001:db8::1', ipv4='198.51.100.7')
        self.assertEqual((neither.length, both.length), (2, 22))

        # a hand-built option with both flags clear warns, its length of 6 left to the list
        bogus = RedirectOption(type=Option.Redirect_Mobility_Option, length=6,
                               flags={'K': 0, 'N': 0, 'reserved': 0}, ipv6=None, ipv4=None)
        with self.assertWarnsRegex(ProtocolWarning, 'K and N flags: both clear$'):
            self.assertEqual(proto._read_opt_redirect(bogus, options=None).length, 8)  # type: ignore[arg-type]

        # parsed, the same option of 8 octets in a Binding Refresh Request warns of both
        raw = bytes.fromhex('3b01000000000000' '2f06000000000000')
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            mh = MH(raw, len(raw))
            self.assertEqual(MH.from_data(mh.info).data, raw)
        reported = [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]
        self.assertEqual([sum('Length disagrees with its fields' in message for message in reported),
                          sum(message.endswith('K and N flags: both clear') for message in reported)], [2, 2])

    def test_mh_nested_suboptions_build_from_raw_kwargs(self) -> None:
        """A nested sub-option built from keyword arguments must keep every field.

        The round-trip tests cannot catch this: rebuilding from an already-parsed
        data model goes down the ``option is not None`` branch, which reads the
        model. Only *fresh* construction from keyword arguments reaches the
        ``kwargs`` branch, and a field whose name collides with one of the maker's
        own parameters never arrives there.

        Guards against the makers taking the data model as a parameter named
        ``data``: the vendor-specific quality-of-service attribute of
        :rfc:`7222#section-4.2.11` has a *field* called ``data``, so a caller's
        ``data=`` binds to the model parameter and ``kwargs.get('data')`` always sees
        nothing. The payload is dropped with no exception and the length written as
        though it were empty -- ``vendor`` and ``subtype`` arrive intact, which
        makes it look like a partial success. The parameter is ``option``, which no
        sub-option field is called.
        """
        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
        from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.qos_attribute import QoSAttribute
        from pcapkit.protocols.internet.mh.protocol import MH

        proto = object.__new__(MH)
        payload = b'\xde\xad\xbe\xef'

        # the registered vendor-specific attribute, whose ``data`` field is the
        # case the docstring describes
        attr = proto._make_qos_attribute(  # type: ignore[arg-type]
            QoSAttribute.QoS_Vendor_Specific_Attribute,
            vendor=32473, subtype=3, data=payload)
        self.assertEqual(attr.vendor, 32473)
        self.assertEqual(attr.subtype, 3)
        self.assertEqual(attr.data, payload, 'the vendor payload was dropped')
        self.assertEqual(attr.length, 7 + len(payload))
        self.assertEqual(len(attr.pack()), attr.length + 2)

        # every family's unassigned fallback takes a ``data`` keyword too
        unassigned = [
            ('qos attribute', proto._make_qos_attribute, QoSAttribute(200)),  # type: ignore[arg-type]
            ('flow id sub-option', proto._make_fid_suboption, FlowIDSuboption(200)),  # type: ignore[arg-type]
            ('ani sub-option', proto._make_ani_suboption, ANISuboption(200)),  # type: ignore[arg-type]
            ('lcmp sub-option', proto._make_lcmp_suboption,  # type: ignore[arg-type]
             LMAControlledMAGSuboption(200)),
        ]
        for label, maker, code in unassigned:
            with self.subTest(label):
                built = maker(code, data=payload)
                self.assertEqual(built.data, payload, 'the sub-option data was dropped')
                self.assertEqual(built.length, len(payload))

        # and the traffic selector sub-option, whose payload field is ``selector``
        # rather than ``data`` -- included so the two spellings stay distinguished
        selector = proto._make_fid_suboption(  # type: ignore[arg-type]
            FlowIDSuboption.Traffic_Selector, ts_format=1, selector=payload)
        self.assertEqual(selector.selector, payload)
        self.assertEqual(selector.length, 2 + len(payload))

        # finally the same thing through the public interface, since that is how a
        # caller meets it: the attribute has to survive being nested in an option
        # and packed
        option = proto._make_opt_qos(  # type: ignore[arg-type]
            Option.Quality_of_Service, sr_id=1, dscp=46, oc=1,
            attributes=[(QoSAttribute.QoS_Vendor_Specific_Attribute,
                         {'vendor': 32473, 'subtype': 3, 'data': payload})])
        self.assertIn(payload, option.pack())

    def test_mh_cga_parameters_option_parses(self) -> None:
        """The CGA Parameters option parses end to end.

        This guards against a :exc:`KeyError` on the exact reproduction below:
        sizing
        :attr:`~pcapkit.corekit.cga.schema.CGAParameter.extensions`
        reads ``pkt['length']``, a name only the enclosing
        :class:`~pcapkit.corekit.cga.schema.CGAParametersOption`
        declares, so :class:`~pcapkit.corekit.fields.misc.SchemaField` has to
        let the nested lookup fall through to the enclosing schema rather than
        hand it a fresh packet dict (#445). It also guards against a
        :class:`~pcapkit.corekit.fields.misc.ForwardMatchField` miscounted into
        the nested schema's length (#446/#456). See also
        :meth:`tests.corekit.test_fields_misc_packet_context.
        CGAParametersRegressionTests.test_cga_parameters_option_parses_end_to_end`
        for the same reproduction asserting the parsed fields.
        """
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        # type 12: a 16-octet modifier, 8-octet subnet prefix, one collision count octet
        # and a SubjectPublicKeyInfo (#4156) -- no extensions, then padding to 8 octets
        key = spki_key()
        size = 10 + 25 + len(key)
        pad = -size % 8
        raw = bytes.fromhex(f'11{(size + pad) // 8 - 1:02x}0000123400000c{25 + len(key):02x}'
                            '0000000000000000000000000000086f' '0000000020010db8' '00') + key \
            + (bytes([1, pad - 2]) + bytes(pad - 2) if pad > 1 else bytes(pad))
        self.assertEqual(len(raw), size + pad)

        mh = MH(io.BytesIO(raw), len(raw), extension=True)
        option = mh.info.options[Option.CGA_Parameters]
        self.assertEqual(len(option.parameters), 1)
        self.assertEqual(option.parameters[0].prefix, 0x20010db8)

    def test_mnp_model_without_a_length_refuses_an_invalid_prefix(self) -> None:
        """A Mobile Network Prefix model lacking its length takes its prefix's, so one no IPv6 prefix raises."""
        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        proto = object.__new__(MH)
        code = Option.Mobile_Network_Prefix_Option
        # NOTE: A parse holds the prefix as an address, whose length is all 128 bits.
        made = proto._make_opt_mnp(code, SimpleNamespace(reserved=b'\x00', prefix_length=None,
                                                         prefix=ip_address('2001:db8::1')))
        self.assertEqual(made.pack()[2:4].hex(), '0080')
        for prefix in ('192.0.2.0/24', '::/129'):
            with self.subTest(prefix=prefix), \
                    self.assertRaisesRegex(ProtocolError, rf"invalid mobile network prefix: '{prefix}'$"):
                proto._make_opt_mnp(code, SimpleNamespace(reserved=b'\x00', prefix_length=None, prefix=prefix))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class MHExtensionMembershipTests(unittest.TestCase):
    """``in`` on a terminal MH layer parsed from an IPv6 chain (#2487).

    The MH layer is taken from ``IPv6.extension_headers`` in extension mode.
    ``in`` on it answers for its own name and does not raise. The frame is
    built in memory; no capture is read.
    """

    def test_terminal_mh_membership_does_not_raise(self) -> None:
        import struct  # pylint: disable=import-outside-toplevel
        import warnings  # pylint: disable=import-outside-toplevel

        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.mh.protocol import MH

        # MH: next=59, Hdr Len 0 (8 octets), MH type 0, reserved, checksum
        mh_body = struct.pack('!BBBBH', 59, 0, 0, 0, 0) + bytes(4)
        data = struct.pack('!IHBB', 6 << 28, len(mh_body), 135, 64) + bytes(32) + mh_body
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            ipv6 = IPv6(io.BytesIO(data), len(data))
        (mh,) = [ext for ext in ipv6.extension_headers.values() if isinstance(ext, MH)]

        self.assertIn('MH', mh)
        self.assertNotIn('ESP', mh)


if __name__ == '__main__':
    unittest.main()
