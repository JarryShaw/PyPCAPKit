# -*- coding: utf-8 -*-
"""PyShark Tools
===================

:mod:`pcapkit.toolkit.pyshark` contains the adapters for the `PyShark`_ engine.
The reassembly and flow tracing adapters return the data their
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` if the frame
cannot be used for it.

.. note::

   `PyShark`_ reports dissected fields, not octets, so this module has no
   reassembly adapter, :func:`tcp_traceflow` reports an empty header and
   payload, :func:`udp_traceflow` an empty payload, and :func:`sctp_traceflow`
   no user data.

"""
import decimal
import functools
import ipaddress
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.foundation.engines.pyshark import PyShark
from pcapkit.foundation.traceflow.ip.data import Packet as TF_IP_Packet
from pcapkit.foundation.traceflow.sctp.data import Packet as TF_SCTP_Packet
from pcapkit.foundation.traceflow.tcp.data import Packet as TF_TCP_Packet
from pcapkit.foundation.traceflow.udp.data import Packet as TF_UDP_Packet
from pcapkit.toolkit.pcap import _sctp_stops
from pcapkit.utilities.exceptions import MissingKeyError, ProtocolError

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

    from pyshark.packet.packet import Packet

__all__ = ['packet2dict', 'packet2timestamp', 'tcp_traceflow', 'udp_traceflow', 'ip_traceflow',
           'sctp_traceflow', 'ENCAP_TYPE_TO_LINKTYPE', 'FILTER_NAME_TO_LINKTYPE']

#: Message prefix shared by every message below, read off
#: :attr:`PyShark.__engine_name__
#: <pcapkit.foundation.engines.pyshark.PyShark.__engine_name__>` rather than
#: spelled out, so the engine cannot be renamed there and still be named the old
#: way here (:issue:`2304`).
_ENGINE = PyShark.__engine_name__

#: ``frame.encap_type`` -- Wireshark's internal ``WTAP_ENCAP_*`` number, which |pyshark|_
#: exposes as ``packet.frame_info.encap_type`` -- to the matching
#: :class:`~pcapkit.const.reg.linktype.LinkType` member. This is the primary link-type source of
#: :func:`_linktype`, which every flow tracing adapter here calls; ``FILTER_NAME_TO_LINKTYPE``
#: below is only its fallback.
#:
#: A ``WTAP_ENCAP_*`` number is **not** a DLT: it is 25 where the DLT is 113, 15 where it is 0, and
#: 2 where it is 6, so it needs this table rather than a cast. What it does do is distinguish
#: encapsulations that the PDML root layer's *filter* name cannot, which is the whole reason this
#: table exists: ``sll`` is both ``LINUX_SLL`` (113) and ``LINUX_SLL2`` (276), ``null`` is both
#: ``NULL`` (0) and ``LOOP`` (108), ``raw`` is ``RAW`` (101), ``IPV4`` (228) and ``IPV6`` (229),
#: ``ppp`` is ``PPP`` (9) and ``PPP_WITH_DIR`` (204), ``lapd`` is ``LAPD`` (203) and
#: ``LINUX_LAPD`` (177). ``frame.encap_type`` separates every one of those pairs.
#:
#: Every entry was measured, not transcribed, with ``editcap``/``tshark`` 4.6.9 or 5.0.0::
#:
#:     editcap -F pcap -T <encap> examples/captures/in.pcap out.pcap
#:     # value := the network field at offset 20 of out.pcap's pcap file header
#:     # key   := the frame.encap_type that `tshark -r out.pcap -c 1 -T pdml` then reports
#:
#: so each pair is one round trip through Wireshark's own ``wiretap/pcap-common.c``, in the read
#: direction |pyshark|_ actually exercises. In the source, the trailing comment on each line
#: names the ``editcap -T`` encapsulation that produced it.
#:
#: What the sweep does **not** cover, since that bounds this table: of the 226 encapsulations
#: ``editcap -T`` accepts in 4.6.9 and the 231 in 5.0.0, 157 and 160 could be written as pcap
#: from the Ethernet source above, and the other 69 and 71 refused the rewrite, so they are
#: untested. In neither release does a key map to two DLTs or a DLT read back as two keys, and
#: a key both releases measured reads from the same DLT in each, except those in
#: :data:`_ENCAP_TYPE_MOVED`. Each key is below except ``frame.encap_type`` 32 (``editcap -T
#: hhdlc``, DLT 121), left out because :class:`~pcapkit.const.reg.linktype.LinkType` has no
#: member for 121. An encapsulation absent from this table raises rather than resolving to a
#: near-miss DLT.
#:
#: A key whose DLT a later Wireshark release moved keeps its 4.6.9 member here; from that
#: release on, :data:`_ENCAP_TYPE_MOVED` names the member :func:`_linktype` resolves it to.
#: Keys 228 (``zwave-tap``), 229 (``dect_nr_tap``) and 230 (``gsmtap_um``) need no such entry,
#: as no release means anything else by them: ``wiretap/wtap.h`` first defines them in the 4.7.3
#: development release, whose ``wiretap/pcap-common.c`` reads them from DLTs 297, 304 and 217,
#: as every release since does (:issue:`3596`).
ENCAP_TYPE_TO_LINKTYPE = cast('dict[int, Enum_LinkType]', {
    1: Enum_LinkType.ETHERNET,                     # ether
    2: Enum_LinkType.IEEE802_5,                    # tr
    3: Enum_LinkType.SLIP,                         # slip
    4: Enum_LinkType.PPP,                          # ppp
    6: Enum_LinkType.FDDI,                         # fddi,fddi-nettl,fddi-swapped
    7: Enum_LinkType.RAW,                          # rawip
    8: Enum_LinkType.ARCNET_BSD,                   # arcnet
    9: Enum_LinkType.ARCNET_LINUX,                 # arcnet_linux
    10: Enum_LinkType.ATM_RFC1483,                 # atm-rfc1483
    11: Enum_LinkType.ATM_CLIP,                    # linux-atm-clip
    13: Enum_LinkType.SUNATM,                      # atm-pdus
    15: Enum_LinkType.NULL,                        # null
    18: Enum_LinkType.IP_OVER_FC,                  # ip-over-fc
    19: Enum_LinkType.PPP_WITH_DIR,                # ppp-with-direction
    20: Enum_LinkType.IEEE802_11,                  # ieee-802-11,ieee-802-11-radio
    21: Enum_LinkType.IEEE802_11_PRISM,            # ieee-802-11-prism
    23: Enum_LinkType.IEEE802_11_RADIOTAP,         # ieee-802-11-radiotap
    24: Enum_LinkType.IEEE802_11_AVS,              # ieee-802-11-avs
    25: Enum_LinkType.LINUX_SLL,                   # linux-sll
    26: Enum_LinkType.FRELAY,                      # frelay,frelay-with-direction
    28: Enum_LinkType.C_HDLC,                      # chdlc
    29: Enum_LinkType.CISCO_IOS,                   # ios
    30: Enum_LinkType.LTALK,                       # ltalk
    33: Enum_LinkType.DOCSIS,                      # docsis
    36: Enum_LinkType.SDLC,                        # sdlc
    37: Enum_LinkType.TZSP,                        # tzsp
    38: Enum_LinkType.ENC,                         # enc
    39: Enum_LinkType.PFLOG,                       # pflog
    41: Enum_LinkType.BLUETOOTH_HCI_H4,            # bluetooth-h4
    42: Enum_LinkType.MTP2,                        # mtp2
    43: Enum_LinkType.MTP3,                        # mtp3
    44: Enum_LinkType.LINUX_IRDA,                  # irda
    45: Enum_LinkType.USER0,                       # user0
    46: Enum_LinkType.USER1,                       # user1
    47: Enum_LinkType.USER2,                       # user2
    48: Enum_LinkType.USER3,                       # user3
    49: Enum_LinkType.USER4,                       # user4
    50: Enum_LinkType.USER5,                       # user5
    51: Enum_LinkType.USER6,                       # user6
    52: Enum_LinkType.USER7,                       # user7
    53: Enum_LinkType.USER8,                       # user8
    54: Enum_LinkType.USER9,                       # user9
    55: Enum_LinkType.USER10,                      # user10
    56: Enum_LinkType.USER11,                      # user11
    57: Enum_LinkType.USER12,                      # user12
    58: Enum_LinkType.USER13,                      # user13
    59: Enum_LinkType.USER14,                      # user14
    60: Enum_LinkType.USER15,                      # user15
    61: Enum_LinkType.SYMANTEC_FIREWALL,           # symantec
    62: Enum_LinkType.APPLE_IP_OVER_IEEE1394,      # ap1394
    63: Enum_LinkType.BACNET_MS_TP,                # bacnet-ms-tp
    66: Enum_LinkType.GPRS_LLC,                    # gprs-llc
    67: Enum_LinkType.JUNIPER_ATM1,                # juniper-atm1
    68: Enum_LinkType.JUNIPER_ATM2,                # juniper-atm2
    69: Enum_LinkType.REDBACK_SMARTEDGE,           # redback
    75: Enum_LinkType.MTP2_WITH_PHDR,              # mtp2-with-phdr
    76: Enum_LinkType.JUNIPER_PPPOE,               # juniper-pppoe
    77: Enum_LinkType.GCOM_T1E1,                   # gcom-tie1
    78: Enum_LinkType.GCOM_SERIAL,                 # gcom-serial
    81: Enum_LinkType.JUNIPER_MLPPP,               # juniper-mlppp
    82: Enum_LinkType.JUNIPER_MLFR,                # juniper-mlfr
    83: Enum_LinkType.JUNIPER_ETHER,               # juniper-ether
    84: Enum_LinkType.JUNIPER_PPP,                 # juniper-ppp
    85: Enum_LinkType.JUNIPER_FRELAY,              # juniper-frelay
    86: Enum_LinkType.JUNIPER_CHDLC,               # juniper-chdlc
    87: Enum_LinkType.JUNIPER_GGSN,                # juniper-ggsn
    88: Enum_LinkType.LINUX_LAPD,                  # linux-lapd
    91: Enum_LinkType.JUNIPER_VP,                  # juniper-vp
    92: Enum_LinkType.USB_FREEBSD,                 # usb-freebsd
    93: Enum_LinkType.IEEE802_16_MAC_CPS,          # ieee-802-16-mac-cps
    95: Enum_LinkType.USB_LINUX,                   # usb-linux
    97: Enum_LinkType.PPI,                         # ppi
    98: Enum_LinkType.ERF,                         # erf
    99: Enum_LinkType.BLUETOOTH_HCI_H4_WITH_PHDR,  # bluetooth-h4-linux
    100: Enum_LinkType.SITA,                       # sita-wan
    101: Enum_LinkType.SCCP,                       # sccp
    103: Enum_LinkType.IPMB_KONTRON,               # ipmb-kontron
    104: Enum_LinkType.IEEE802_15_4_WITHFCS,       # wpan
    105: Enum_LinkType.X2E_XORAYA,                 # x2e-xoraya
    106: Enum_LinkType.FLEXRAY,                    # flexray
    107: Enum_LinkType.LIN,                        # lin
    108: Enum_LinkType.MOST,                       # most
    109: Enum_LinkType.CAN20B,                     # can20b
    111: Enum_LinkType.X2E_SERIAL,                 # x2e-serial
    112: Enum_LinkType.I2C_LINUX,                  # i2c-linux
    113: Enum_LinkType.IEEE802_15_4_NONASK_PHY,    # wpan-nonask-phy
    115: Enum_LinkType.USB_LINUX_MMAPPED,          # usb-linux-mmap
    121: Enum_LinkType.FC_2,                       # fc2
    122: Enum_LinkType.FC_2_WITH_FRAME_DELIMS,     # fc2sof
    124: Enum_LinkType.IPNET,                      # ipnet
    125: Enum_LinkType.CAN_SOCKETCAN,              # socketcan
    127: Enum_LinkType.IEEE802_15_4_NOFCS,         # wpan-nofcs
    129: Enum_LinkType.IPV4,                       # rawip4
    130: Enum_LinkType.IPV6,                       # rawip6
    131: Enum_LinkType.LAPD,                       # lapd
    132: Enum_LinkType.DVB_CI,                     # dvbci
    133: Enum_LinkType.MUX27010,                   # mux27010
    135: Enum_LinkType.NETANALYZER,                # netanalyzer
    136: Enum_LinkType.NETANALYZER_TRANSPARENT,    # netanalyzer-transparent
    138: Enum_LinkType.MPEG_2_TS,                  # mp2ts
    139: Enum_LinkType.PPP_ETHER,                  # pppoes
    140: Enum_LinkType.NFC_LLCP,                   # nfc-llcp
    141: Enum_LinkType.NFLOG,                      # nflog
    146: Enum_LinkType.DBUS,                       # dbus
    147: Enum_LinkType.AX25_KISS,                  # ax25-kiss
    148: Enum_LinkType.AX25,                       # ax25
    149: Enum_LinkType.SCTP,                       # sctp
    151: Enum_LinkType.JUNIPER_SERVICES,           # juniper-svcs
    152: Enum_LinkType.USBPCAP,                    # usb-usbpcap
    153: Enum_LinkType.RTAC_SERIAL,                # rtac-serial
    154: Enum_LinkType.BLUETOOTH_LE_LL,            # bluetooth-le-ll
    155: Enum_LinkType.WIRESHARK_UPPER_PDU,        # wireshark-upper-pdu
    157: Enum_LinkType.STANAG_5066_D_PDU,          # s5066-dpdu
    158: Enum_LinkType.NETLINK,                    # netlink
    159: Enum_LinkType.BLUETOOTH_LINUX_MONITOR,    # bluetooth-linux-monitor
    160: Enum_LinkType.BLUETOOTH_BREDR_BB,         # bluetooth-bredr-bb-rf
    161: Enum_LinkType.BLUETOOTH_LE_LL_WITH_PHDR,  # bluetooth-le-ll-rf
    171: Enum_LinkType.PKTAP,                      # pktap
    172: Enum_LinkType.EPON,                       # epon
    173: Enum_LinkType.IPMI_HPM_2,                 # ipmi-trace
    174: Enum_LinkType.LOOP,                       # loop
    177: Enum_LinkType.ISO_14443,                  # iso14443
    178: Enum_LinkType.GPF_T,                      # gfp-t
    179: Enum_LinkType.GPF_F,                      # gfp-f
    180: Enum_LinkType.IPOIB,                      # ip-ib
    181: Enum_LinkType.A429,                       # juniper-vn
    182: Enum_LinkType.USB_DARWIN,                 # usb-darwin
    183: Enum_LinkType.LORATAP,                    # loratap
    184: Enum_LinkType.EXP_ETHERNET,               # xeth
    185: Enum_LinkType.VSOCK,                      # vsock
    186: Enum_LinkType.NORDIC_BLE,                 # nordic_ble
    197: Enum_LinkType.JUNIPER_ST,                 # juniper-st
    198: Enum_LinkType.ETHERNET_MPACKET,           # ether-mpacket
    199: Enum_LinkType.DOCSIS31_XRA31,             # docsis31_xra31
    200: Enum_LinkType.DISPLAYPORT_AUX,            # dpauxmon
    204: Enum_LinkType.EBHSCR,                     # ebhscr
    205: Enum_LinkType.VPP_DISPATCH,               # vpp
    206: Enum_LinkType.IEEE802_15_4_TAP,           # wpan-tap
    208: Enum_LinkType.USB_2_0,                    # usb-20
    210: Enum_LinkType.LINUX_SLL2,                 # linux-sll2
    211: Enum_LinkType.Z_WAVE_SERIAL,              # zwave-serial
    212: Enum_LinkType.ETW,                        # etw
    214: Enum_LinkType.ZBOSS_NCP,                  # zbncp
    215: Enum_LinkType.USB_2_0_LOW_SPEED,          # usb-20-low
    216: Enum_LinkType.USB_2_0_FULL_SPEED,         # usb-20-full
    217: Enum_LinkType.USB_2_0_HIGH_SPEED,         # usb-20-high
    219: Enum_LinkType.AUERSWALD_LOG,              # auerlog
    220: Enum_LinkType.ATSC_ALP,                   # alp
    221: Enum_LinkType.FIRA_UCI,                   # fira-uci
    222: Enum_LinkType.SILABS_DEBUG_CHANNEL,       # silabs-dch
    223: Enum_LinkType.MDB,                        # mdb
    225: Enum_LinkType.DECT_NR,                    # dect_nr
    228: Enum_LinkType.ZWAVE_TAP,                  # zwave-tap
    229: Enum_LinkType.DECT_NR_TAP,                # dect_nr_tap
    230: Enum_LinkType.GSMTAP_UM,                  # gsmtap_um
})  # a cast, as mypy reads aenum members as int (#2145)

#: ``frame.encap_type`` key -> the first Wireshark release, as ``(major, minor)``, whose
#: ``wiretap/pcap-common.c`` reads it from a different DLT, and the
#: :class:`~pcapkit.const.reg.linktype.LinkType` member for that DLT. Below that release,
#: ``ENCAP_TYPE_TO_LINKTYPE`` holds the member (:issue:`3592`).
#:
#: ``WTAP_ENCAP_ETW`` is 212 in 4.6.9 and 5.0.0 alike. 4.6.9 reads it from DLT 290
#: (``ETW``); 5.0.0 reads it from DLT 305 (``ETW2``) and refuses a 290 capture. Release
#: candidates 5.0.0rc0 and rc1 still read 290, though |pyshark|_ reports them as 5.0.0.
_ENCAP_TYPE_MOVED = cast('dict[int, tuple[tuple[int, int], Enum_LinkType]]', {
    212: ((5, 0), Enum_LinkType.ETW2),
})  # a cast, as mypy reads aenum members as int (#2145)

#: Wireshark display-filter name -> :class:`~pcapkit.const.reg.linktype.LinkType` member, used by
#: :func:`_linktype` **only** when the frame layer carries no ``frame.encap_type`` field for
#: ``ENCAP_TYPE_TO_LINKTYPE`` above to key on -- every capture measured for that table did carry
#: one, so this is a defensive path rather than the usual one. PyShark takes the name verbatim from
#: the PDML
#: ``<proto name=...>`` attribute, which is Wireshark's own dissector *filter* name -- the third
#: argument to ``proto_register_protocol()`` in the relevant ``epan/dissectors/packet-*.c`` -- and
#: that vocabulary is not :class:`~pcapkit.const.reg.linktype.LinkType`'s: Ethernet's filter
#: name is ``eth``, never
#: ``ETHERNET``.
#:
#: Every entry comes from the same sweep as ``ENCAP_TYPE_TO_LINKTYPE`` above: the root ``<proto
#: name=...>`` of ``tshark -r out.pcap -c 1 -T pdml`` against the DLT in ``out.pcap``'s own file
#: header. In the source, the trailing comment on each line names the ``editcap -T`` encapsulation
#: that produced it, so an entry can be re-checked, or corrected when upstream moves, by rerunning
#: that one rewrite. Names are listed even where they already spell their
#: :class:`~pcapkit.const.reg.linktype.LinkType` member
#: (``docsis``, ``fddi``, ``pflog``, ...): there is deliberately **no** fallback onto a like-named
#: member, because upper-casing the name is exactly what would answer 101 for a ``rawip6`` capture
#: and 0 for a ``DLT_LOOP`` one -- valid DLTs, wrong ones, and silent (:issue:`843`).
#:
#: These classes of name are absent, each measured rather than assumed:
#:
#: * **Ambiguous** -- one name, several DLTs, and the PDML node does not say which arrived. These
#:   cannot be mapped at any size: ``user_dlt`` (16 DLTs), ``bluetooth`` (6), ``usb`` (5),
#:   ``usbll`` (4), ``raw`` (3), and ``arcnet``, ``gfp``, ``i2c``, ``lapd``, ``mtp2``,
#:   ``netanalyzer``, ``null``, ``ppp``, ``sll``, ``wlan``, ``wpan`` (2 each).
#: * **Pseudo-protocols** -- ``fake-field-wrapper``, which |pyshark|_ reports as ``data`` and
#:   which is the root of every swept encapsulation with no dissector, and ``_ws.malformed``,
#:   the root for the one capture ``tshark`` could not parse. Neither names a link type.
#: * **Unswept** -- the encapsulations ``editcap -T`` would not write as pcap from an Ethernet
#:   source. No evidence either way was gathered for them.
#:
#: Caveats on what "unambiguous" means here. It means unambiguous *within* each release's swept
#: encapsulations: an unswept one could still root at the same name (``ether-nettl`` and
#: ``tr-nettl`` are the obvious candidates, for ``eth`` and ``tr``). And some entries -- ``llc``,
#: ``sctp``, ``pppoes``, ``fpp`` and ``irlap`` -- name a *payload* dissector that happened to be the
#: outermost PDML node for exactly one encapsulation, rather than a link-layer dissector
#: registered against a ``WTAP_ENCAP_*``. These caveats are why this table is the fallback and
#: ``frame.encap_type`` is the primary key; ``eth`` and ``tr`` additionally check out against
#: Wireshark's own registrations (``packet-eth.c`` on ``WTAP_ENCAP_ETHERNET``, ``packet-tr.c`` on
#: ``WTAP_ENCAP_TOKEN_RING``).
FILTER_NAME_TO_LINKTYPE = cast('dict[str, Enum_LinkType]', {
    'alp': Enum_LinkType.ATSC_ALP,                             # alp
    'ap1394': Enum_LinkType.APPLE_IP_OVER_IEEE1394,            # ap1394
    'atm': Enum_LinkType.SUNATM,                               # atm-pdus
    'ax25': Enum_LinkType.AX25,                                # ax25
    'ax25_kiss': Enum_LinkType.AX25_KISS,                      # ax25-kiss
    'can': Enum_LinkType.CAN_SOCKETCAN,                        # socketcan
    'chdlc': Enum_LinkType.C_HDLC,                             # chdlc
    'clip': Enum_LinkType.ATM_CLIP,                            # linux-atm-clip
    'dbus': Enum_LinkType.DBUS,                                # dbus
    'dect_nr': Enum_LinkType.DECT_NR,                          # dect_nr
    'dect_nr_tap': Enum_LinkType.DECT_NR_TAP,                  # dect_nr_tap
    'docsis': Enum_LinkType.DOCSIS,                            # docsis
    'dpauxmon': Enum_LinkType.DISPLAYPORT_AUX,                 # dpauxmon
    'ebhscr': Enum_LinkType.EBHSCR,                            # ebhscr
    'enc': Enum_LinkType.ENC,                                  # enc
    'epon': Enum_LinkType.EPON,                                # epon
    'erf': Enum_LinkType.ERF,                                  # erf
    'eth': Enum_LinkType.ETHERNET,                             # ether
    'exported_pdu': Enum_LinkType.WIRESHARK_UPPER_PDU,         # wireshark-upper-pdu
    'fc': Enum_LinkType.FC_2,                                  # fc2
    'fcsof': Enum_LinkType.FC_2_WITH_FRAME_DELIMS,             # fc2sof
    'fddi': Enum_LinkType.FDDI,                                # fddi,fddi-nettl,fddi-swapped
    'flexray': Enum_LinkType.FLEXRAY,                          # flexray
    'fpp': Enum_LinkType.ETHERNET_MPACKET,                     # ether-mpacket
    'fr': Enum_LinkType.FRELAY,                                # frelay,frelay-with-direction
    'gsmtap': Enum_LinkType.GSMTAP_UM,                         # gsmtap_um
    'ipfc': Enum_LinkType.IP_OVER_FC,                          # ip-over-fc
    'ipmi.trace': Enum_LinkType.IPMI_HPM_2,                    # ipmi-trace
    'ipnet': Enum_LinkType.IPNET,                              # ipnet
    'ipoib': Enum_LinkType.IPOIB,                              # ip-ib
    'irlap': Enum_LinkType.LINUX_IRDA,                         # irda
    'lin': Enum_LinkType.LIN,                                  # lin
    'llap': Enum_LinkType.LTALK,                               # ltalk
    'llc': Enum_LinkType.ATM_RFC1483,                          # atm-rfc1483
    'llcgprs': Enum_LinkType.GPRS_LLC,                         # gprs-llc
    'loratap': Enum_LinkType.LORATAP,                          # loratap
    'mstp': Enum_LinkType.BACNET_MS_TP,                        # bacnet-ms-tp
    'mtp3': Enum_LinkType.MTP3,                                # mtp3
    'mux27010': Enum_LinkType.MUX27010,                        # mux27010
    'nflog': Enum_LinkType.NFLOG,                              # nflog
    'nordic_ble': Enum_LinkType.NORDIC_BLE,                    # nordic_ble
    'pflog': Enum_LinkType.PFLOG,                              # pflog
    'pktap': Enum_LinkType.PKTAP,                              # pktap
    'ppi': Enum_LinkType.PPI,                                  # ppi
    'pppoes': Enum_LinkType.PPP_ETHER,                         # pppoes
    'radiotap': Enum_LinkType.IEEE802_11_RADIOTAP,             # ieee-802-11-radiotap
    'redback': Enum_LinkType.REDBACK_SMARTEDGE,                # redback
    'rtacser': Enum_LinkType.RTAC_SERIAL,                      # rtac-serial
    'sccp': Enum_LinkType.SCCP,                                # sccp
    'sctp': Enum_LinkType.SCTP,                                # sctp
    'sdlc': Enum_LinkType.SDLC,                                # sdlc
    'silabs-dch': Enum_LinkType.SILABS_DEBUG_CHANNEL,          # silabs-dch
    'sita': Enum_LinkType.SITA,                                # sita-wan
    'tr': Enum_LinkType.IEEE802_5,                             # tr
    'tzsp': Enum_LinkType.TZSP,                                # tzsp
    'uci': Enum_LinkType.FIRA_UCI,                             # fira-uci
    'vpp': Enum_LinkType.VPP_DISPATCH,                         # vpp
    'vsock': Enum_LinkType.VSOCK,                              # vsock
    'wpan-nonask-phy': Enum_LinkType.IEEE802_15_4_NONASK_PHY,  # wpan-nonask-phy
    'xra': Enum_LinkType.DOCSIS31_XRA31,                       # docsis31_xra31
})  # a cast, as mypy reads aenum members as int (#2145)

#: PyShark's text for a boolean field -> its value. tshark 4.x spells one ``'True'``/``'False'``
#: (measured for ``tcp.flags_syn``, ``tcp.flags_fin`` and ``tcp.flags_reset`` with PyShark 0.6
#: on tshark 4.6.9); ``'1'``/``'0'`` is accepted as well (:issue:`1514`).
_BOOLEAN_FIELD = {'1': True, '0': False, 'True': True, 'False': False}  # type: dict[str, bool]


def _parse_flag(value: 'Any', name: 'str') -> 'bool':
    """Parse a boolean PyShark field, such as ``tcp.flags_syn``.

    Args:
        value: The field as PyShark reports it, a ``LayerFieldsContainer``
            (a :obj:`str` subclass).
        name: The field's name, for the error message.

    Returns:
        The flag's value.

    Raises:
        ProtocolError: If ``value`` is not a :obj:`str` spelling ``'1'``,
            ``'0'``, ``'True'`` or ``'False'``.

    """
    if isinstance(value, str):
        flag = _BOOLEAN_FIELD.get(str(value))
        if flag is not None:
            return flag
    raise ProtocolError(f'{_ENGINE}: invalid boolean field {name}: {value!r}')


def _parse_epoch(value: 'Any') -> 'float':
    """Parse PyShark's ``frame.time_epoch``, such as ``'1500000000.000638000'``.

    Args:
        value: The field as PyShark reports it, decimal text.

    Returns:
        The timestamp, as the :obj:`float` nearest the decimal value.

    Raises:
        ProtocolError: If ``value`` is not decimal text.

    """
    try:
        return float(decimal.Decimal(str(value)))
    except decimal.InvalidOperation:
        raise ProtocolError(f'{_ENGINE}: invalid frame.time_epoch: {value!r}') from None


def _absolute(tcp: 'Any', name: 'str') -> 'int':
    """Read the absolute TCP sequence or acknowledgement number.

    Args:
        tcp: PyShark TCP layer.
        name: ``'seq'`` or ``'ack'``.

    Returns:
        ``tcp.<name>_raw``, the number on the wire, or ``tcp.<name>`` where
        tshark does not report the former.

    Note:
        tshark's ``tcp.seq`` and ``tcp.ack`` are *relative* to the flow's first
        number by default (``0`` where the wire says ``832175175``).
        ``tcp.seq_raw`` and ``tcp.ack_raw`` exist from Wireshark 3.2: they are
        absent from 3.0.0's ``epan/dissectors/packet-tcp.c`` and present in
        3.2.0's and 4.2.2's. On an older tshark the fallback is relative unless
        its ``tcp.relative_sequence_numbers`` preference is off.

    """
    value = getattr(tcp, f'{name}_raw', None)
    if value is None:
        value = getattr(tcp, name)
    return int(value)


def _frame_layer(packet: 'Packet') -> 'Any':
    """Find the ``frame`` layer of a PyShark packet.

    Args:
        packet: PyShark packet.

    Returns:
        The layer named ``frame``, or :data:`None` if the record has none.

    Note:
        PyShark takes the second PDML ``<proto>`` as ``frame_info``. On a packet
        with a comment that is ``pkt_comment``, and the frame layer is
        ``layers[0]`` (measured on ``test.pcapng`` frames 1 and 6 with tshark
        4.6.9), so the layer is looked up by name, as the engine does (:issue:`1515`).

    """
    for layer in (packet.frame_info, *packet.layers):
        if layer.layer_name == 'frame':
            return layer
    return None


def packet2dict(packet: 'Packet') -> 'dict[str, Any]':
    """Convert PyShark packet into :obj:`dict`.

    Args:
        packet: PyShark packet.

    Returns:
        A :obj:`dict` mapping of packet data, with the ``frame`` layer's fields
        at the top level and each later layer nested in the one before it. A
        packet comment, which PyShark reports as ``frame_info`` in place of the
        frame layer, is kept under its own ``PKT_COMMENT`` key. A record with
        no ``frame`` layer keeps PyShark's ``frame_info`` at the top level.

    """
    dict_ = {}  # type: dict[str, Any]
    frame = _frame_layer(packet)
    if frame is None:
        frame = packet.frame_info
    for field in frame.field_names:
        dict_[field] = getattr(frame, field)
    if packet.frame_info is not frame:
        note = packet.frame_info
        dict_[note.layer_name.upper()] = {field: getattr(note, field) for field in note.field_names}

    tempdict = dict_
    for layer in packet.layers:
        if layer is frame:
            continue
        tempdict[layer.layer_name.upper()] = {}
        tempdict = tempdict[layer.layer_name.upper()]
        for field in layer.field_names:
            tempdict[field] = getattr(layer, field)

    return dict_


def packet2timestamp(packet: 'Packet') -> 'float':
    """Read the capture timestamp of a PyShark packet.

    Args:
        packet: PyShark packet.

    Returns:
        ``frame.time_epoch``, as the :obj:`float` nearest its decimal value. A
        record without one reads the PDML ``geninfo`` timestamp PyShark keeps as
        ``sniff_timestamp`` instead. A Simple Packet Block carries no timestamp,
        so tshark reports no ``frame.time_epoch`` for it, and that one is
        ``'0.000000000'``, the UNIX epoch (measured on ``test.pcapng`` frame 4).

    Raises:
        ProtocolError: If the timestamp is not decimal text.

    .. versionadded:: 1.7.0

    """
    frame = _frame_layer(packet)
    epoch = None if frame is None else getattr(frame, 'time_epoch', None)
    if epoch is None:
        epoch = packet.sniff_timestamp
    return _parse_epoch(epoch)


def _carrier(packet: 'Packet', transport: 'str' = 'tcp') -> 'tuple[Any, Any]':
    """Fetch the TCP, UDP or SCTP layer of a PyShark packet and the IP layer that carries it.

    Args:
        packet: PyShark packet.
        transport: ``'tcp'``, the default, ``'udp'`` or ``'sctp'``, the layer to
            fetch.

    Returns:
        The ``ip`` or ``ipv6`` layer nearest above the packet's first
        ``transport`` layer, and that layer; :data:`None` for either the packet
        lacks.

    Note:
        The nearest is the innermost IP layer of an IP-in-IP tunnel
        (:rfc:`2003`, :rfc:`2473`, :rfc:`4213`), whose addresses are the TCP,
        UDP or SCTP endpoints'. ``packet.ip`` is the first
        ``ip`` layer instead, which is the tunnel's (:issue:`1581`).

    .. versionchanged:: 1.10.0

       Takes ``transport`` (:issue:`2956`).

    .. versionchanged:: 1.11.0

       Takes ``'sctp'`` as ``transport`` (:issue:`3198`).

    """
    ip = None  # type: Any
    for layer in packet.layers:
        name = layer.layer_name.lower()
        if name == transport:
            return ip, layer
        if name in ('ip', 'ipv6'):
            ip = layer
    return ip, None


def _has_fixed_header(tcp: 'Any') -> 'bool':
    """Whether tshark dissected the whole fixed TCP header of a PyShark TCP layer.

    Args:
        tcp: PyShark TCP layer.

    Returns:
        Whether the layer carries ``tcp.urgent_pointer``.

    Note:
        A segment is traced only if its 20-octet fixed header
        (:rfc:`9293#section-3.1`) was captured and its Data Offset is at
        least 5. tshark omits fields in both other cases, measured with
        tshark 4.6.9 (:issue:`1611`):

        * a Data Offset below 5 stops the dissection at ``tcp.hdr_len``, so
          ``tcp.ack`` and the ``tcp.flags`` fields are absent;
        * a header cut at octet *k* keeps the fields that fit: no TCP layer
          below 4, the ports only below 14, and no ``tcp.urgent_pointer``
          below 20.

        ``tcp.urgent_pointer`` covers octets 18 and 19, the last of the fixed
        header. ``dissect_tcp`` in :file:`epan/dissectors/packet-tcp.c` adds
        it unconditionally once the Data Offset check passes, in 2.6.0, 3.0.0
        and 4.6.0, after every field :func:`tcp_traceflow` reads.

    """
    return 'urgent_pointer' in tcp.field_names


def _has_addresses(ip: 'Any') -> 'bool':
    """Whether tshark reported both addresses of a PyShark IP layer.

    Args:
        ip: PyShark ``ip`` or ``ipv6`` layer.

    Returns:
        Whether the layer carries its ``src`` and ``dst`` fields.

    Note:
        tshark reports no ``ip.dst`` behind an LSRR or SSRR option whose route
        data is no whole number of addresses ("Suboption would go past end of
        option"), measured with tshark 4.6.9. Reading it unchecked raises a bare
        :exc:`AttributeError` out of :func:`tcp_traceflow`, which would end the
        extraction (:issue:`1671`).

    """
    names = ip.field_names
    return 'src' in names and 'dst' in names


@functools.lru_cache(maxsize=None)
def _tshark_version() -> 'tuple[int, ...]':
    """Read the release of the :program:`tshark` that |pyshark|_ runs.

    Returns:
        The release numbers ``pyshark.tshark.tshark.get_tshark_version()`` reports, as
        ``(5, 0, 0)``, for the :program:`tshark` that a capture opened with no
        ``tshark_path`` runs, as :class:`~pcapkit.foundation.engines.pyshark.PyShark`
        opens its capture.

    Note:
        Cached, since each call runs ``tshark -v``, measured at 0.16 seconds with
        5.0.0, for every frame of an encapsulation in :data:`_ENCAP_TYPE_MOVED`.

    .. versionadded:: 1.10.1

    """
    from pyshark.tshark.tshark import get_tshark_version  # pylint: disable=import-outside-toplevel # isort:skip
    return tuple(get_tshark_version().release)


def _encap_linktype(encap_type: 'int', version: 'Callable[[], tuple[int, ...]]') -> 'Enum_LinkType':
    """Resolve a ``frame.encap_type`` key to a link type, by the :program:`tshark` release that read it.

    Args:
        encap_type: The ``frame.encap_type`` key.
        version: Returns that release, as :func:`_tshark_version` does. Called only for a
            key in :data:`_ENCAP_TYPE_MOVED`.

    Returns:
        The member :data:`_ENCAP_TYPE_MOVED` names, from the release it gives on;
        otherwise the one :data:`~pcapkit.toolkit.pyshark.ENCAP_TYPE_TO_LINKTYPE` maps
        the key to.

    Raises:
        KeyError: If :data:`~pcapkit.toolkit.pyshark.ENCAP_TYPE_TO_LINKTYPE` has no such
            key.

    .. versionadded:: 1.10.1

    """
    moved = _ENCAP_TYPE_MOVED.get(encap_type)
    if moved is not None and version() >= moved[0]:
        return moved[1]
    return ENCAP_TYPE_TO_LINKTYPE[encap_type]


def _linktype(packet: 'Packet') -> 'Enum_LinkType':
    """Resolve the data link type of a PyShark packet, for a flow tracing record.

    Args:
        packet: PyShark packet.

    Returns:
        The link type ``frame.encap_type`` resolves to by :func:`_encap_linktype`, for
        the release :func:`_tshark_version` reads, or, for a frame without that
        field, the one the root layer's name maps to in
        :data:`~pcapkit.toolkit.pyshark.FILTER_NAME_TO_LINKTYPE`. The filter name
        is only the fallback since one name serves several DLTs (:issue:`843`).

    Raises:
        MissingKeyError: If the link type cannot be resolved either way, rather
            than guessing one (:issue:`775`).
        ProtocolError: If the packet has no ``frame`` layer.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.10.1

       A key in :data:`_ENCAP_TYPE_MOVED` resolves by the :program:`tshark` release, so
       Wireshark 5.0's ETW frames are ``LinkType.ETW2`` (:issue:`3592`). Its Z-Wave TAP,
       DECT NR TAP and GSMTAP Um frames are ``LinkType.ZWAVE_TAP``,
       ``LinkType.DECT_NR_TAP`` and ``LinkType.GSMTAP_UM`` (:issue:`3596`).

    """
    # found by name: ``frame_info`` is ``pkt_comment`` on a commented packet
    frame = _frame_layer(packet)
    if frame is None:
        raise ProtocolError(f'{_ENGINE}: packet {packet.number} has no frame layer')
    encap_type = getattr(frame, 'encap_type', None)
    if encap_type is None:
        name = [layer for layer in packet.layers if layer is not frame][0].layer_name
        try:
            return FILTER_NAME_TO_LINKTYPE[name.lower()]
        except KeyError:
            raise MissingKeyError(name) from None
    try:
        return _encap_linktype(int(encap_type), _tshark_version)
    except (KeyError, ValueError):
        raise MissingKeyError('frame.encap_type=%s' % encap_type) from None


def tcp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_TCP_Packet | None':
    """Trace packet flow for TCP.

    A packet can be traced if it contains a TCP layer with a whole fixed header (see
    :func:`_has_fixed_header`), keyed by the IP layer that carries it -- in an IP-in-IP
    tunnel, the innermost (see :func:`_carrier`) -- if tshark reports both its addresses
    (see :func:`_has_addresses`).

    Args:
        packet: PyShark packet.
        count: Packet index. If not provided, defaults to ``-1``. The engine
            passes its own frame count, not tshark's ``frame.number``, which
            also numbers records that are not packets (:issue:`1515`).

    Returns:
        Data for TCP flow tracing (:term:`trace.tcp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    Raises:
        MissingKeyError: If the frame's link type cannot be resolved.
        ProtocolError: If the packet has no ``frame`` layer, a TCP flag field is
            not a boolean tshark spelling, or ``frame.time_epoch`` is not decimal
            text.

    See Also:
        :class:`pcapkit.foundation.traceflow.tcp.traceflow.TCP`

    .. versionchanged:: 1.5.0

       The link type is resolved from ``frame.encap_type`` through
       :data:`~pcapkit.toolkit.pyshark.ENCAP_TYPE_TO_LINKTYPE`, or, for a
       frame without that field, from the root layer's name through
       :data:`~pcapkit.toolkit.pyshark.FILTER_NAME_TO_LINKTYPE`. One that
       cannot be resolved either way raises
       :exc:`~pcapkit.utilities.exceptions.MissingKeyError`; 1.4.x looked up
       the root layer's name only, which gave the wrong DLT for ``ppp``,
       ``null``, ``lapd`` and ``raw`` (:issue:`843`).

    """
    ip, tcp = _carrier(packet)
    if ip is not None and tcp is not None and _has_fixed_header(tcp) and _has_addresses(ip):
        data = TF_TCP_Packet(  # type: ignore[type-var]
            protocol=_linktype(packet),                                          # data link type
            index=count,                                                         # frame number
            frame=packet2dict(packet),                                           # extracted packet
            syn=_parse_flag(tcp.flags_syn, 'tcp.flags_syn'),                     # TCP synchronise (SYN) flag
            fin=_parse_flag(tcp.flags_fin, 'tcp.flags_fin'),                     # TCP finish (FIN) flag
            rst=_parse_flag(tcp.flags_reset, 'tcp.flags_reset'),                 # TCP reset (RST) flag
            src=ipaddress.ip_address(ip.src),                                    # source IP
            dst=ipaddress.ip_address(ip.dst),                                    # destination IP
            srcport=int(tcp.srcport),                                            # TCP source port
            dstport=int(tcp.dstport),                                            # TCP destination port
            timestamp=packet2timestamp(packet),                                  # timestamp
            seq=_absolute(tcp, 'seq'),                                           # TCP sequence number
            ack=_absolute(tcp, 'ack'),                                           # TCP acknowledgement number
            # NOTE: PyShark reports fields, not octets, so both are empty;
            # ``Extractor`` refuses ``TraceFlowOptions(analyze=True)`` on this engine.
            header=b'',                                                          # unavailable
            payload=bytearray(),                                                 # unavailable
        )
        return data
    return None


def udp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_UDP_Packet | None':
    """Trace packet flow for UDP.

    A packet can be traced if it contains a UDP layer whose ports tshark reports,
    keyed by the IP layer that carries it -- in an IP-in-IP tunnel, the innermost
    (see :func:`_carrier`) -- if tshark reports both its addresses (see
    :func:`_has_addresses`).

    Args:
        packet: PyShark packet.
        count: Packet index, as for :func:`tcp_traceflow`.

    Returns:
        Data for UDP flow tracing (:term:`trace.udp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`. Its payload is empty, since PyShark
        reports fields, not octets.

    Raises:
        MissingKeyError: If the frame's link type cannot be resolved (see
            :func:`_linktype`).
        ProtocolError: If the packet has no ``frame`` layer, or
            ``frame.time_epoch`` is not decimal text.

    See Also:
        :class:`pcapkit.foundation.traceflow.udp.traceflow.UDP`

    .. versionadded:: 1.10.0

    """
    ip, udp = _carrier(packet, 'udp')
    if ip is None or udp is None or not _has_addresses(ip):
        return None
    names = udp.field_names
    if 'srcport' not in names or 'dstport' not in names:
        return None
    return TF_UDP_Packet(
        protocol=_linktype(packet),                     # data link type
        index=count,                                    # frame number
        frame=packet2dict(packet),                      # extracted packet
        src=ipaddress.ip_address(ip.src),               # source IP
        dst=ipaddress.ip_address(ip.dst),               # destination IP
        srcport=int(udp.srcport),                       # UDP source port
        dstport=int(udp.dstport),                       # UDP destination port
        timestamp=packet2timestamp(packet),             # timestamp
        payload=b'',                                    # unavailable
    )


def _values(layer: 'Any', name: 'str') -> 'list[str]':
    """Read every value tshark reports for a field of a PyShark layer.

    Args:
        layer: PyShark layer.
        name: The field's name, as :attr:`field_names` lists it.

    Returns:
        The field's values, in the order tshark reports them, as ``sctp.chunk_type``
        is reported once per chunk; none if the layer has no such field.

    .. versionadded:: 1.11.0

    """
    if name not in layer.field_names:
        return []
    field = getattr(layer, name)
    return [str(item.get_default_value()) for item in getattr(field, 'all_fields', ())] or [str(field)]


#: tshark's field holding each chunk type's Initiate Tag or T bit
#: (:file:`epan/dissectors/packet-sctp.c`).
_SCTP_FIELDS = {
    Enum_Chunk.Initiation: 'init_initiate_tag',
    Enum_Chunk.Initiation_Acknowledgement: 'initack_initiate_tag',
    Enum_Chunk.Abort: 'abort_t_bit',
    Enum_Chunk.Shutdown_Complete: 'shutdown_complete_t_bit',
}  # type: dict[int, str]


def sctp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_SCTP_Packet | None':
    """Trace packet flow for SCTP associations.

    A packet can be traced if it contains an SCTP layer whose ports and
    verification tag tshark reports, keyed by the IP layer that carries it -- in
    an IP-in-IP tunnel, the innermost (see :func:`_carrier`) -- if tshark reports
    both its addresses (see :func:`_has_addresses`). Its chunks are those whose
    ``sctp.chunk_type`` tshark reports, up to one whose type stops the processing
    of the packet (see :func:`pcapkit.toolkit.pcap._sctp_stops`).

    Args:
        packet: PyShark packet.
        count: Packet index, as for :func:`tcp_traceflow`.

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) if the ``packet`` can
        be traced; otherwise :data:`None`. Its user data is empty, since PyShark
        reports fields, not octets. Each INIT, INIT ACK, ABORT and SHUTDOWN
        COMPLETE chunk is matched to its own Initiate Tag or T bit by its place
        among the chunks of its type, as tshark reports one per chunk.

    Raises:
        MissingKeyError: If the frame's link type cannot be resolved (see
            :func:`_linktype`).
        ProtocolError: If the packet has no ``frame`` layer, a T bit field is
            not a boolean tshark spelling, or ``frame.time_epoch`` is not decimal
            text.

    See Also:
        :class:`pcapkit.foundation.traceflow.sctp.traceflow.SCTP`

    .. versionadded:: 1.11.0

    """
    ip, sctp = _carrier(packet, 'sctp')
    if ip is None or sctp is None or not _has_addresses(ip):
        return None
    names = sctp.field_names
    if 'srcport' not in names or 'dstport' not in names or 'verification_tag' not in names:
        return None

    kinds = []  # type: list[Enum_Chunk]
    seen = {}  # type: dict[Enum_Chunk, int]
    init_tag = None  # type: Optional[int]
    initiated = reflected = False
    for value in _values(sctp, 'chunk_type'):
        kind = int(value)
        if _sctp_stops(kind):
            break
        chunk = Enum_Chunk.get(kind)
        kinds.append(chunk)
        if chunk not in _SCTP_FIELDS:
            continue
        nth = seen[chunk] = seen.get(chunk, -1) + 1
        reported = _values(sctp, _SCTP_FIELDS[chunk])
        if chunk in (Enum_Chunk.Initiation, Enum_Chunk.Initiation_Acknowledgement):
            if not initiated:
                initiated = True
                # NOTE: tshark reports no Initiate Tag where the Length ends before it.
                init_tag = int(reported[nth], 0) if nth < len(reported) else None
        elif nth < len(reported) and _parse_flag(reported[nth], f'sctp.{_SCTP_FIELDS[chunk]}'):
            reflected = True
    return TF_SCTP_Packet(
        protocol=_linktype(packet),                     # data link type
        index=count,                                    # frame number
        frame=packet2dict(packet),                      # extracted packet
        src=ipaddress.ip_address(ip.src),               # source IP
        dst=ipaddress.ip_address(ip.dst),               # destination IP
        srcport=int(sctp.srcport),                      # SCTP source port
        dstport=int(sctp.dstport),                      # SCTP destination port
        vtag=int(str(sctp.verification_tag), 0),        # verification tag
        timestamp=packet2timestamp(packet),             # timestamp
        chunks=tuple(kinds),                            # chunk types
        init_tag=init_tag,                              # initiate tag of an INIT or INIT ACK
        reflected=reflected,                            # T bit of an ABORT or SHUTDOWN COMPLETE
        user_data=(),                                   # unavailable
    )


def ip_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_IP_Packet | None':
    """Trace packet flow for IP conversations.

    A packet can be traced if its first ``ip`` or ``ipv6`` layer, the outermost,
    whose conversation it belongs to, has both addresses tshark reports (see
    :func:`_has_addresses`).

    Args:
        packet: PyShark packet.
        count: Packet index, as for :func:`tcp_traceflow`.

    Returns:
        Data for IP flow tracing (:term:`trace.ip.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    Raises:
        MissingKeyError: If the frame's link type cannot be resolved (see
            :func:`_linktype`).
        ProtocolError: If the packet has no ``frame`` layer, or
            ``frame.time_epoch`` is not decimal text.

    See Also:
        :class:`pcapkit.foundation.traceflow.ip.traceflow.IP`

    .. versionadded:: 1.10.0

    """
    ip = next((layer for layer in packet.layers if layer.layer_name.lower() in ('ip', 'ipv6')), None)
    if ip is None or not _has_addresses(ip):
        return None
    return TF_IP_Packet(
        protocol=_linktype(packet),                     # data link type
        index=count,                                    # frame number
        frame=packet2dict(packet),                      # extracted packet
        src=ipaddress.ip_address(ip.src),               # source IP
        dst=ipaddress.ip_address(ip.dst),               # destination IP
        timestamp=packet2timestamp(packet),             # timestamp
    )
