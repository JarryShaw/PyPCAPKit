# -*- coding: utf-8 -*-
"""The Length tables ``check_length`` reads are ``Rule`` records of a ``RuleSet`` table.

GitHub issue #4229, #4225's Q4 (a): PPP's ``MIMIC_OPTION_LENGTH``, DHCP's
``MIMIC_SIZES`` and DCCP's ``MIMIC_RULES`` give each engine's rule at a
site as the verdict of a ``Rule``, the fields of a ``Length`` or ``'accept'``. Each
table's verdicts are pinned whole, at every site it holds a record for, against the
mapping it was written as before, so a record dropped or changed fails.

"""
import unittest

from pcapkit.const.dccp.option import Option as DCCP_Option
from pcapkit.const.dhcp.option import Option as DHCP_Option
from pcapkit.const.ppp.bacp_option import BACPOption
from pcapkit.const.ppp.bap_option import BAPOption
from pcapkit.const.ppp.bcp_option import BCPOption
from pcapkit.const.ppp.cbcp_option import CBCPOption
from pcapkit.const.ppp.ccp_option import CCPOption
from pcapkit.const.ppp.ecp_option import ECPOption
from pcapkit.const.ppp.osinlcp_option import OSINLCPOption
from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption
from pcapkit.const.ppp.protocol import Protocol as PPP_Protocol
from pcapkit.protocols.application.dhcp import mimic as dhcp
from pcapkit.protocols.link.ppp import mimic as ppp
from pcapkit.protocols.transport.dccp import mimic as dccp
from pcapkit.utilities.conformance import RuleSet

#: Test tier (#1958): per-protocol table checks, interpreter-independent pure Python.
__tier__ = 'LATEST'

ENGINES = ('wireshark', 'dpkt', 'scapy')

#: Each table's verdicts, ``{site: {engine: verdict}}``, as its mapping held them.
PPP = {
    (PPP_Protocol.OSI_Network_Layer_Control_Protocol, OSINLCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (PPP_Protocol.OSI_Network_Layer_Control_Protocol, OSINLCPOption.Align_NPDU): {'wireshark': (3, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (PPP_Protocol.Bridging_NCP, BCPOption.Bridge_Identification): {'wireshark': (4, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.Line_Identification): {'wireshark': (4, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.MAC_Support): {'wireshark': (3, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.Tinygram_Compression): {'wireshark': (3, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.LAN_Identification): {'wireshark': (3, True, None)},
    (PPP_Protocol.Bridging_NCP, BCPOption.MAC_Address): {'wireshark': (8, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.IEEE_802_Tagged_Frame): {'wireshark': (3, True, ())},
    (PPP_Protocol.Bridging_NCP, BCPOption.Management_Inline): {'wireshark': (3, True, (2,))},
    (PPP_Protocol.Bridging_NCP, BCPOption.Bridge_Control_Packet_Indicator): {'wireshark': (3, True, (2,))},
    (PPP_Protocol.PPP_Muxing_Control_Protocol, PPPMuxCPOption.Vendor_Specific): {'wireshark': 'accept'},
    (PPP_Protocol.PPP_Muxing_Control_Protocol, PPPMuxCPOption.Default_PID): {'wireshark': (4, True, ())},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 1): {'wireshark': (3, True, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 3): {'wireshark': (3, True, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 4): {'wireshark': (3, False, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 6): {'wireshark': (3, False, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 7): {'wireshark': (3, True, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 8): {'wireshark': (6, True, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 9): {'wireshark': (3, True, None)},
    (PPP_Protocol.Vendor_Specific_Network_Control_Protocol, 11): {'wireshark': (10, True, None)},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.OUI): {'wireshark': (6, False, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.Stac_Electronics_LZS): {'wireshark': (5, False, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.Microsoft_PPC): {'wireshark': (6, True, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.Gandalf_FZA): {'wireshark': (3, False, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.BSD_Compress): {'wireshark': (3, True, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.LZS_DCP): {'wireshark': (6, True, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.MVRCA): {'wireshark': (4, True, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.Deflate): {'wireshark': (4, True, ())},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.Unassigned_25): {'wireshark': (3, True, None)},
    (PPP_Protocol.Compression_Control_Protocol, CCPOption.V_44_LZJH_Compression_Protocol):
        {'wireshark': (4, False, None)},
    (PPP_Protocol.CallBack_Control_Protocol, CBCPOption.No_Callback): {'wireshark': 'accept'},
    (PPP_Protocol.CallBack_Control_Protocol, CBCPOption.User_Specified_Number): {'wireshark': (4, False, (), (4,))},
    (PPP_Protocol.CallBack_Control_Protocol, CBCPOption.Pre_Specified_Number): {'wireshark': (4, True, (2, 3), (4,))},
    (PPP_Protocol.CallBack_Control_Protocol, CBCPOption.List_of_Numbers): {'wireshark': (4, False, None, (4,))},
    (PPP_Protocol.BACP_Bandwidth_Allocation_Control_Protocol, BACPOption.Favored_Peer): {'wireshark': (6, True, ())},
    (PPP_Protocol.BAP, BAPOption.Link_Type): {'wireshark': (5, True, range(4, 0x100))},
    (PPP_Protocol.BAP, BAPOption.Phone_Delta): {'wireshark': (4, False, ())},
    (PPP_Protocol.BAP, BAPOption.No_Phone_Number_Needed): {'wireshark': (2, True, ())},
    (PPP_Protocol.BAP, BAPOption.Link_Discriminator): {'wireshark': (4, True, ())},
    (PPP_Protocol.BAP, BAPOption.Call_Status): {'wireshark': (4, True, ())},
    (PPP_Protocol.Encryption_Control_Protocol, ECPOption.OUI): {'scapy': 'accept'},
    (PPP_Protocol.Encryption_Control_Protocol, ECPOption.Deprecated): {'scapy': 'accept'},
    (PPP_Protocol.Encryption_Control_Protocol, ECPOption.ECPOption_3DESE): {'scapy': 'accept'},
    (PPP_Protocol.Encryption_Control_Protocol, ECPOption.DESE_bis): {'scapy': 'accept'},
}
DHCP = {
    DHCP_Option.Subnet_Mask: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Time_Offset: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Boot_File_Size: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Swap_Server: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Forward_On_Off: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.SrcRte_On_Off: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Max_DG_Assembly: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Default_IP_TTL: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.MTU_Timeout: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.MTU_Interface: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.MTU_Subnet: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Broadcast_Address: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Mask_Discovery: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Mask_Supplier: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Router_Discovery: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Router_Request: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Trailers: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.ARP_Timeout: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Ethernet: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Default_TCP_TTL: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Keepalive_Time: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Keepalive_Data: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.NETBIOS_Node_Type: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Address_Request: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Address_Time: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Overload: {'wireshark': (1, False), 'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.DHCP_Msg_Type: {'wireshark': (1, False, (), (0,)), 'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.DHCP_Server_Id: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.DHCP_Max_Msg_Size: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Renewal_Time: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Rebinding_Time: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Client_NDI: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.UUID_GUID: {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.IPv6_Only_Preferred: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Auto_Config: {'dpkt': 'accept', 'scapy': 'accept'},
    DHCP_Option.Subnet_Selection_Option: {'dpkt': 'accept', 'scapy': 'accept'},
}
DCCP = {
    DCCP_Option.NDP_Count: {'wireshark': ((3, 4, 5, 6, 7, 8), True, (), (2,))},
    'reserved': {'wireshark': 'accept'},
}


def snapshot(table: 'RuleSet') -> 'dict[object, dict[str, object]]':
    """Each engine's verdict at each site ``table`` holds a record for, where it gives one."""
    found = {}  # type: dict[object, dict[str, object]]
    for site in dict.fromkeys(rule.site for rule in table):
        verdicts = ((engine, table[site].verdict(engine)) for engine in ENGINES)
        found[site] = {engine: verdict for engine, verdict in verdicts if verdict is not None}
    return found


class TableTests(unittest.TestCase):
    """Each table is a ``RuleSet`` table, and gives every engine's rule its mapping gave."""

    def test_each_table_is_rules(self) -> None:
        for table in (ppp.MIMIC_OPTION_LENGTH, dhcp.MIMIC_SIZES, dccp.MIMIC_RULES):
            with self.subTest(table=table):
                self.assertIsInstance(table, RuleSet)

    def test_every_verdict(self) -> None:
        for table, expected in ((ppp.MIMIC_OPTION_LENGTH, PPP), (dhcp.MIMIC_SIZES, DHCP),
                                (dccp.MIMIC_RULES, DCCP)):
            with self.subTest(table=table):
                self.assertEqual(snapshot(table), expected)


if __name__ == '__main__':
    unittest.main()
