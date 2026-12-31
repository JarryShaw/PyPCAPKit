# -*- coding: utf-8 -*-
"""GitHub issue #4356: an option list asks a site of its package's ``mimic`` module, not a ``length_mimic`` hook.

``OptionField`` takes ``length_site``, a ``Site`` of the package's ``MIMIC_RULES``, and asks
``engine_verdict`` there of an item whose Length disagrees with its fields. These checks hold:

* :class:`TestSites` -- every list that took a hook names its package's site, and
  ``length_mimic`` is refused;
* :class:`TestVerdicts` -- each site gives what its hook gave, under every
  :envvar:`PCAPKIT_MIMIC` value, over every code its registry names and a grid of
  mismatches. The ``old_*`` functions are the base's hooks, copied verbatim but for
  their docstrings, as ``OptionField._mimic_length`` called them with ``config.MIMIC``;
* :class:`TestMismatch` -- SCTP's nested lists count what is left within the chunk's
  Length, as its ``_mimic_length`` override did.

This module is unit-tier and reads no capture.

"""
import copy
import importlib
import itertools
import unittest
from typing import TYPE_CHECKING, cast

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable

#: Test tier (#1958): pure-Python verdict tables, interpreter-independent.
__tier__ = 'LATEST'

#: Each package's sites, by the schema modules naming them.
SITES = {
    'internet.hip': ('internet.hip', {'parameter_length'}),
    'internet.hopopt': ('internet.ipv6_ext', {'option_length'}),
    'internet.icmpv6': ('internet.icmpv6', {'nd_option_length'}),
    'internet.ipv4': ('internet.ipv4', {'option_length'}),
    'internet.ipv6_opts': ('internet.ipv6_ext', {'option_length'}),
    'internet.ipv6_route': ('internet.ipv6_route', {'srh_tlv_length'}),
    'internet.mh': ('internet.mh', {'option_length', 'ani_suboption_length'}),
    'misc.pcapng': ('misc.pcapng', {'shb_option_length', 'idb_option_length', 'epb_option_length',
                                    'pb_option_length', 'nrb_record_length', 'nrb_option_length',
                                    'isb_option_length', 'dsb_option_length'}),
    'transport.sctp': ('transport.sctp', {'chunk_length', 'parameter_length', 'heartbeat_parameter_length',
                                          'cause_length'}),
    'transport.tcp': ('transport.tcp', {'option_length'}),
}


class Item(dict):
    """An item unpacked, read by item and by attribute, as the sites read it."""

    def __getattr__(self, name: 'str') -> 'Any':
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None


# NOTE: The base's hooks, as ``OptionField._mimic_length`` called them.

def old_hip(engine, param, mismatch):  # pylint: disable=unused-argument
    return 'accept' if engine == 'wireshark' else None


def old_ipv4(engine, option, mismatch):
    from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
    if engine == 'wireshark':
        return 'refuse' if mismatch.fields > mismatch.declared else None
    # NOTE: ``IPOption.dispatch_hook`` picks these classes of fixed fields by the option number;
    # fields running past the list leave Scapy the rest as ``Raw``.
    if engine == 'scapy' and mismatch.fields <= mismatch.left and option.type in (
            Enum_OptionNumber.SID, Enum_OptionNumber.MTUP, Enum_OptionNumber.MTUR,
            Enum_OptionNumber.TR, Enum_OptionNumber.ADDEXT, Enum_OptionNumber.RTRALT):
        return 'fields'
    return 'accept'


def old_ipv6_ext(engine, option, mismatch):
    from pcapkit.const.ipv6.option import Option as Enum_Option
    from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode as Enum_SMFDPDMode
    if engine == 'wireshark':
        # NOTE: ``dissect_opt_lio`` clamps the Line ID to the Length silently, and reads nothing of an
        # Opt Data Len of 0, which it flags.
        if option['type'] == Enum_Option.Line_Identification_Option and mismatch.fields > mismatch.declared:
            return 'accept' if mismatch.declared > 2 else None
        if mismatch.past:
            return 'refuse'
        # NOTE: ``dissect_opt_smf_dpd`` reads an H-bit past an Opt Data Len of 0, and no HAV (#3911).
        if option['type'] == Enum_Option.SMF_DPD and getattr(option, 'mode', None) == Enum_SMFDPDMode.H_DPD:
            return 'accept'
        # NOTE: Fields past the header would take octets of the next one, which reads them again,
        # so the option ends at its Length there.
        if not mismatch.declared < mismatch.fields <= mismatch.left:
            return None
        # NOTE: ``dissect_opt_mpl`` and ``dissect_opt_smf_dpd`` check no Length, and
        # ``dissect_opt_calipso`` flags one below 8 alone (#3911).
        if option['type'] in (Enum_Option.MPL_Option, Enum_Option.SMF_DPD) or (
                option['type'] == Enum_Option.CALIPSO and mismatch.declared >= 10):
            return 'fields'
        return 'fields-flagged'
    # NOTE: Fields running past the list leave Scapy the rest of ``_OptionsField`` as ``Raw``.
    if engine == 'scapy' and mismatch.fields <= mismatch.left and option['type'] in (
            Enum_Option.Router_Alert, Enum_Option.RPL_Option_0x63, Enum_Option.Jumbo_Payload,
            Enum_Option.Home_Address):
        return 'fields'
    return 'accept'


def old_ipv6_route(engine, tlv, mismatch):  # pylint: disable=unused-argument
    return None if engine == 'wireshark' else 'accept'


def old_mh(engine, option, mismatch):
    from pcapkit.const.mh.option import Option as Enum_Option
    code = option['type']
    if engine == 'wireshark':
        # NOTE: ``proto_reg_handoff_mip6`` registers a ``mip6.option`` dissector for these types; the
        # others are marked as not dissected, as unset.
        if not (Enum_Option.PadN <= code <= Enum_Option.Local_Mobility_Anchor_Address_Option
                or Enum_Option.Redirect_Capability_Mobility_Option <= code <= Enum_Option.Access_Network_Identifier
                or code == Enum_Option.Delegated_Mobile_Network_Prefix):
            return None
        if mismatch.declared > mismatch.fields:
            return 'accept' if code in (Enum_Option.MN_ID_OPTION_TYPE, Enum_Option.GRE_Key_Option,
                                        Enum_Option.Redirect_Mobility_Option) else None
        if code == Enum_Option.MN_ID_OPTION_TYPE:
            return 'accept'
        return None if code in (Enum_Option.Care_of_Test, Enum_Option.Delegated_Mobile_Network_Prefix) else 'refuse'
    # NOTE: ``moboptcls`` maps these types to classes of fixed fields, the others to ones sized by
    # ``olen`` or to ``MIP6OptUnknown``.
    if engine == 'scapy':
        return 'fields' if mismatch.fields <= mismatch.left and code in (
            Enum_Option.Binding_Refresh_Advice, Enum_Option.Alternate_Care_of_Address, Enum_Option.Nonce_Indices,
            Enum_Option.Authorization_Data, Enum_Option.Mobile_Network_Prefix_Option,
            Enum_Option.Mobility_Header_Link_Layer_Address_option, Enum_Option.MESG_ID_OPTION_TYPE,
            Enum_Option.CGA_Parameters_Request, Enum_Option.Care_of_Test_Init,
        ) else 'accept'
    return None


def old_ani(engine, suboption, mismatch):  # pylint: disable=unused-argument
    from pcapkit.const.mh.ani_suboption import ANISuboption as Enum_ANISuboption
    if engine == 'wireshark' and suboption['type'] in (Enum_ANISuboption.Network_Identifier,
                                                       Enum_ANISuboption.Geo_Location):
        return 'fields'
    return None


def old_icmpv6(engine, option, mismatch):
    from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
    listed = mismatch.declared > mismatch.fields and option.type in (
        Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
        Enum_NDOption.Target_Address_List,
    )
    if engine == 'wireshark':
        if mismatch.past:
            return 'refuse'
        if listed:
            # NOTE: dissect_icmpv6_nd_opt reads 16 octets from the last 8 an even Length holds (#3416, #3417).
            return 'refuse' if mismatch.declared + 8 > mismatch.left else 'accept'
        if mismatch.fields > mismatch.declared:
            return 'accept'
        return None
    if engine == 'scapy':
        fixed = option.type in (
            Enum_NDOption.Source_Link_layer_Address, Enum_NDOption.Target_Link_layer_Address,
            Enum_NDOption.Prefix_Information, Enum_NDOption.MTU, Enum_NDOption.Advertisement_Interval_Option,
            Enum_NDOption.Home_Agent_Information_Option, Enum_NDOption.PREF64_option,
        )
        # NOTE: Scapy 2.8.0's IP6ListField reads whole addresses and leaves the rest to the next option (#3407);
        # its classes' fixed fields are read whatever follows, so octets declared past a capture decide nothing (#3517).
        return 'fields' if fixed or listed and mismatch.fields <= mismatch.left else 'accept'
    return None


def old_pcapng(block):
    from pcapkit.const.pcapng.option_type import OptionType as Enum_OptionType
    from pcapkit.const.pcapng.record_type import RecordType as Enum_RecordType

    def mimic(engine, option, mismatch):  # pylint: disable=unused-argument
        # NOTE: Codes compare by value whatever their block's namespace, so each is checked in its block.
        code = option['type']
        if engine == 'wireshark':
            if block == 'records':
                # NOTE: ``pcapng_read_name_resolution_block`` reads the options right after an end
                # record's header, whatever its Length.
                return 'fields' if code == Enum_RecordType.nrb_record_end else 'refuse'
            if code in (Enum_OptionType.opt_custom_2988, Enum_OptionType.opt_custom_2989,
                        Enum_OptionType.opt_custom_19372, Enum_OptionType.opt_custom_19373):
                return 'refuse'
            if block == 'idb' and code == Enum_OptionType.if_filter:
                return 'refuse'
            if block == 'epb' and code in (Enum_OptionType.epb_flags, Enum_OptionType.epb_hash,
                                           Enum_OptionType.epb_dropcount, Enum_OptionType.epb_packetid,
                                           Enum_OptionType.epb_queue, Enum_OptionType.epb_verdict):
                return 'refuse'
            if block == 'pb' and code in (Enum_OptionType.pack_flags, Enum_OptionType.pack_hash):
                return 'refuse'
            return 'accept'
        if engine == 'dpkt':
            if block not in ('shb', 'idb', 'epb', 'pb'):
                return None
            if block == 'idb' and code in (Enum_OptionType.if_tsresol, Enum_OptionType.if_tsoffset):
                return 'refuse'
            return 'accept'
        if block not in ('shb', 'idb', 'epb') or code == Enum_OptionType.opt_endofopt:
            return None
        if block == 'idb' and code == Enum_OptionType.if_tsresol:
            return None
        # NOTE: ``_read_block_epb`` skips an empty ``epb_flags``, as its value is falsy.
        return 'refuse' if block == 'epb' and code == Enum_OptionType.epb_flags and option['length'] else 'accept'
    return mimic


def _overruns(item, mismatch, bound):
    from pcapkit.corekit.schema.padding import pad_length
    return mismatch.fields - pad_length(cast('int', item['length']), 4) > bound


def old_chunk(engine, chunk, mismatch):
    from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
    if engine != 'wireshark':
        return 'accept'

    # NOTE: ``dissect_sack_chunk`` reads the blocks and TSNs its counts give, and
    # ``dissect_shutdown_chunk`` its TSN, with no check of the Length first.
    if chunk['type'] == Enum_Chunk.Selective_Acknowledgement:
        wanted = 16 + 4 * (cast('int', chunk['num_gap_blocks'] or 0) + cast('int', chunk['num_dup_tsn'] or 0))
    elif chunk['type'] == Enum_Chunk.Shutdown:
        wanted = 8
    else:
        return 'accept'
    return 'refuse' if wanted > min(mismatch.declared, mismatch.left) else 'accept'


def old_parameter(engine, param, mismatch):
    if engine == 'wireshark':
        # NOTE: ``dissect_parameters`` hands each its padded Length, the last what is left of the chunk's
        # Length, and ``dissect_parameter`` flags the last one's padding with ``ei_sctp_parameter_padding``.
        bound = min(mismatch.declared, mismatch.left)
        if _overruns(param, mismatch, bound):
            return 'refuse'
        return None if bound == mismatch.left and bound > cast('int', param['length']) else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def old_heartbeat(engine, param, mismatch):
    if engine == 'wireshark':
        if mismatch.offset:
            return None
        if _overruns(param, mismatch, mismatch.left):
            return 'refuse'
        return None if cast('int', param['length']) < mismatch.left else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def _scapy_parameter(engine, param, mismatch):
    from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter
    if engine != 'scapy':
        return None
    if mismatch.fields <= mismatch.left and param['type'] in (
            Enum_Parameter.IPv4_Address, Enum_Parameter.IPv6_Address,
            Enum_Parameter.Cookie_Preservative, Enum_Parameter.Forward_TSN_supported):
        return 'fields'
    return 'accept'


def old_cause(engine, cause, mismatch):
    if engine == 'wireshark':
        return 'refuse' if _overruns(cause, mismatch, min(mismatch.declared, mismatch.left)) else 'accept'
    return None


def old_tcp(engine, option, mismatch):
    from pcapkit.const.tcp.mp_tcp_option import MPTCPOption as Enum_MPTCPOption
    from pcapkit.const.tcp.option import Option as Enum_Option
    if engine != 'wireshark':
        return 'accept'
    if option['kind'] in (Enum_Option.Partial_Order_Connection_Permitted, Enum_Option.Partial_Order_Service_Profile,
                          Enum_Option.TCP_Alternate_Checksum_Request):
        return 'accept'
    if option['kind'] != Enum_Option.Multipath_TCP:
        return None

    # NOTE: The list reports no subtype's surplus, which the reader refuses; ``dissect_tcpopt_mptcp``
    # reads a short one's fields within the Length, all of these, the others' up to their variable ones.
    subtype = option['test']['subtype']
    if subtype in (Enum_MPTCPOption.DSS, Enum_MPTCPOption.MP_FAIL, Enum_MPTCPOption.MP_FASTCLOSE,
                   Enum_MPTCPOption.MP_TCPRST):
        return 'refuse'
    return 'refuse' if mismatch.declared < (4 if subtype == Enum_MPTCPOption.MP_CAPABLE else 3) else 'accept'


def codes(enum: 'Any') -> 'list[int]':
    """Every code ``enum`` names, and one past the highest, which it names none of."""
    values = sorted({int(member) for member in enum})
    return [*values, values[-1] + 1]


def mismatches() -> 'Iterable[Any]':
    """A grid of Lengths against fields, each side of the area and of the data."""
    from pcapkit.corekit.fields.collections import LengthMismatch

    for declared, fields, past, offset, left in itertools.product(
            (2, 3, 4, 8, 10, 16, 20), (3, 4, 8, 12, 16, 20, 24), (False, True), (0, 4), (4, 8, 16, 20, 24, 40)):
        if declared != fields:
            yield LengthMismatch(declared, fields, past, offset, left)


def items(key: 'str', enum: 'Any', **extra: 'Iterable[Any]') -> 'Iterable[Item]':
    """Each item of every code ``enum`` names, keyed ``key``, and every value of each ``extra`` field."""
    names = list(extra)
    for code in codes(enum):
        for values in itertools.product(*extra.values()):
            yield Item({key: code, **dict(zip(names, values))})


class TestSites(unittest.TestCase):
    """Every list that took a hook names its package's site, and ``length_mimic`` is refused."""

    def test_each_list_names_a_site(self) -> 'None':
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.schema import Schema

        for name, (table, keys) in SITES.items():
            with self.subTest(schema=name):
                schema = importlib.import_module(f'pcapkit.protocols.{name}.schema')
                rules = importlib.import_module(f'pcapkit.protocols.{table}.mimic').MIMIC_RULES
                found = {field.length_site for value in vars(schema).values()
                         if isinstance(value, type) and issubclass(value, Schema)
                         for field in vars(value).values() if isinstance(field, OptionField)
                         and field.length_site is not None}
                self.assertEqual({site.key for site in found}, keys)
                self.assertTrue(all(rules[site.key] is site for site in found))

    def test_length_mimic_is_gone(self) -> 'None':
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.transport.tcp.schema import Option

        with self.assertRaisesRegex(TypeError, 'length_mimic'):
            OptionField(base_schema=Option, type_name='kind', registry=Option.registry,
                        length_mimic=lambda *args: 'accept')  # pylint: disable=unexpected-keyword-arg
        self.assertFalse(hasattr(OptionField, 'length_mimic'))
        self.assertFalse(hasattr(OptionField, '_mimic_length'))
        for table in {table for table, _ in SITES.values()}:
            module = importlib.import_module(f'pcapkit.protocols.{table}.mimic')
            self.assertEqual([name for name in vars(module) if name.endswith('_length_mimic')], [], table)


class TestVerdicts(unittest.TestCase):
    """Each site gives what its hook gave, under every :envvar:`PCAPKIT_MIMIC` value."""

    def check(self, site: 'Any', old: 'Callable[..., Any]', cases: 'Iterable[Item]') -> 'None':
        from pcapkit.utilities.conformance import engine_verdict

        cases, grid = list(cases), list(mismatches())
        for value in VALUES:
            with self.subTest(site=site.key, engine=value), mimic(value):
                wrong = [(dict(item), mismatch) for item in cases for mismatch in grid
                         if engine_verdict(site, item, mismatch) != (None if value is None
                                                                     else old(value, item, mismatch))]
                self.assertEqual(wrong[:5], [])

    def test_internet(self) -> 'None':
        from pcapkit.const.hip.parameter import Parameter as Enum_HIPParameter
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv6.option import Option as Enum_IPv6Option
        from pcapkit.const.ipv6.srh_tlv import SRHTLV
        from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode
        from pcapkit.const.mh.ani_suboption import ANISuboption
        from pcapkit.const.mh.option import Option as Enum_MHOption
        from pcapkit.protocols.internet.hip.mimic import MIMIC_RULES as HIP
        from pcapkit.protocols.internet.ipv4.mimic import MIMIC_RULES as IPV4
        from pcapkit.protocols.internet.ipv6_ext.mimic import MIMIC_RULES as IPV6_EXT
        from pcapkit.protocols.internet.ipv6_route.mimic import MIMIC_RULES as IPV6_ROUTE
        from pcapkit.protocols.internet.mh.mimic import MIMIC_RULES as MH

        self.check(HIP.parameter_length, old_hip, items('type', Enum_HIPParameter))
        self.check(IPV4.option_length, old_ipv4, items('type', OptionNumber))
        self.check(IPV6_EXT.option_length, old_ipv6_ext, items('type', Enum_IPv6Option, mode=(*SMFDPDMode, None)))
        self.check(IPV6_ROUTE.srh_tlv_length, old_ipv6_route, items('type', SRHTLV))
        self.check(MH.option_length, old_mh, items('type', Enum_MHOption))
        self.check(MH.ani_suboption_length, old_ani, items('type', ANISuboption))

    def test_icmpv6(self) -> 'None':
        """As ``NDOptionField._mimic_length`` took it: an option it reads to its Length is accepted.

        ``_scapy_nd_to_length`` of :mod:`pcapkit.protocols.internet.icmpv6.mimic` holds only
        while a read under ``scapy`` sets it, so it is tried under that value alone.

        """
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.mimic import MIMIC_RULES, _scapy_nd_to_length
        from pcapkit.utilities.compat import scoped_set
        from pcapkit.utilities.conformance import engine_verdict

        self.check(MIMIC_RULES.nd_option_length, old_icmpv6, items('type', NDOption))
        option = Item(type=NDOption.Recursive_DNS_Server_Option)
        with mimic('scapy'), scoped_set(_scapy_nd_to_length, True):
            self.assertEqual({engine_verdict(MIMIC_RULES.nd_option_length, option, mismatch)
                              for mismatch in mismatches()}, {'accept'})

    def test_pcapng(self) -> 'None':
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.const.pcapng.record_type import RecordType
        from pcapkit.protocols.misc.pcapng.mimic import MIMIC_RULES

        for block in ('shb', 'idb', 'epb', 'pb', 'nrb', 'isb', 'dsb'):
            self.check(MIMIC_RULES[f'{block}_option_length'], old_pcapng(block),
                       items('type', OptionType, length=(0, 4)))
        self.check(MIMIC_RULES.nrb_record_length, old_pcapng('records'), items('type', RecordType, length=(0, 4)))

    def test_sctp(self) -> 'None':
        from pcapkit.const.sctp.cause_code import CauseCode
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.const.sctp.parameter import Parameter
        from pcapkit.protocols.transport.sctp.mimic import MIMIC_RULES

        self.check(MIMIC_RULES.chunk_length, old_chunk, items(
            'type', Chunk, length=(4, 16), num_gap_blocks=(None, 0, 1, 3), num_dup_tsn=(None, 0, 2)))
        for site, old in ((MIMIC_RULES.parameter_length, old_parameter),
                          (MIMIC_RULES.heartbeat_parameter_length, old_heartbeat)):
            self.check(site, old, items('type', Parameter, length=(4, 6, 8, 12, 20)))
        self.check(MIMIC_RULES.cause_length, old_cause, items('type', CauseCode, length=(4, 6, 8, 12, 20)))

    def test_tcp(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.mimic import MIMIC_RULES

        self.check(MIMIC_RULES.option_length, old_tcp, items(
            'kind', Option, test=[{'subtype': subtype} for subtype in MPTCPOption]))


class TestMismatch(unittest.TestCase):
    """SCTP's nested lists count what is left within the chunk's Length, as its override did."""

    def test_nested_lists_leave_out_the_padding(self) -> 'None':
        from pcapkit.corekit.fields.collections import LengthMismatch
        from pcapkit.protocols.transport.sctp.schema import SCTP, INITChunk, NestedOptionField

        nested = INITChunk.__fields__['parameters']
        flat = SCTP.__fields__['chunks']
        self.assertIsInstance(nested, NestedOptionField)
        self.assertNotIsInstance(flat, NestedOptionField)
        for total, area, length in itertools.product((8, 20, 32), (0, 6, 12, 20, 40), (0, 4, 8, 20)):
            with self.subTest(total=total, area=area, length=length):
                field = copy.copy(nested)
                field._length, field._area = total, area  # pylint: disable=protected-access
                offset = total - length
                self.assertEqual(field._length_mismatch(5, 9, True, length),  # pylint: disable=protected-access
                                 LengthMismatch(5, 9, True, offset, min(length, max(area - offset, 0))))
                field = copy.copy(flat)
                field._length = total  # pylint: disable=protected-access
                self.assertEqual(field._length_mismatch(5, 9, False, length),  # pylint: disable=protected-access
                                 LengthMismatch(5, 9, False, offset, length))


if __name__ == '__main__':
    unittest.main()
