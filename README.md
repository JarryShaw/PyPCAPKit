<p align="center">
  <img src="https://raw.githubusercontent.com/JarryShaw/PyPCAPKit/main/docs/PyPCAPKit.svg" alt="PyPCAPKit logo" width="200">
</p>

# PyPCAPKit -- Comprehensive Network Packet Analysis Library

> For technical and maintenance information, see the
> **[Official Documentation](https://jarryshaw.github.io/PyPCAPKit/)**.

PyPCAPKit is an open-source Python library for parsing, constructing and analysing
network packets and [PCAP](https://en.wikipedia.org/wiki/Pcap) files, with
[DictDumper](https://github.com/JarryShaw/DictDumper) as its output dumper.

Compared with [Scapy](https://scapy.net), [DPKT](https://dpkt.readthedocs.io) and
[PyShark](https://kiminewt.github.io/pyshark), `pcapkit` reports more detail about each
packet through a more *Pythonic* interface.

Requires **Python 3.11** or later. CI supports 3.11 to 3.15, and never tests the
end-of-life CPythons of its KTLO (keep the lights on) tier, which pip refuses to install
on. Warnings and failures are reported in the [CI reports](https://github.com/JarryShaw/PyPCAPKit/discussions/categories/ci-reports)
discussions.

## Features

| Feature | What it does |
|---|---|
| 📂 **Reading captures** | [`extract()`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/interface/core.html#pcapkit.interface.core.extract) dissects each frame of a PCAP or PCAP-NG file into its protocol layers. |
| 🔨 **Building packets** | Protocol classes [build a packet](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/protocol.html#parsing-and-construction) from the keywords of their `make()`, as well as parsing one from its octets. |
| 🧩 **Reassembly** | `reassembly` rebuilds [IP, TCP, SCTP, UDP FRAG, TLS and DTLS](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/reassembly/index.html) datagrams, and [`pcapkit.foundation.analysis`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/analysis/index.html) parses what it rebuilt. |
| 🧵 **Flow tracing** | `traceflow` follows [TCP, UDP, IP and SCTP](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/traceflow/index.html) flows, after Wireshark's *Follow TCP Stream* and *Follow UDP Stream*. |
| 🔌 **Engines** | `engine` picks [Scapy, DPKT, PyShark, PyPCAP, pcap-ct or PyPCAPFile](https://jarryshaw.github.io/PyPCAPKit/engines.html) to extract in place of `pcapkit`'s own parser. |
| 🎭 **Mimic Mode** | [`PCAPKIT_MIMIC`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/index.html#mimic-mode) makes `pcapkit` follow Wireshark, DPKT or Scapy wherever that engine departs from an RFC `pcapkit` honours. |
| 📝 **Output** | `dump` writes [a tree, JSON, JSON Lines, PLIST, TOML or YAML report, or a PCAP or PCAP-NG file](https://jarryshaw.github.io/PyPCAPKit/pcapkit/interface/core.html#output-file-formats). |
| 💻 **Command line** | [`pcapkit-cli`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/index.html#command-line-tool) extracts a capture into a report from the shell. |
| 📚 **Constants** | The protocols' registries [as enumerations](https://jarryshaw.github.io/PyPCAPKit/pcapkit/const/index.html), which [`pcapkit-vendor`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/vendor/index.html) regenerates from the upstream registries. |
| 🧰 **Extensions** | [Your own protocols, engines, dumpers, reassembly and flow tracing](https://jarryshaw.github.io/PyPCAPKit/ext.html) plug in from outside the library. |

## Why PyPCAPKit

`pcapkit` parses each layer of a frame into typed fields, builds packets from the same
records, follows each RFC as written, and reassembles and traces flows, on third-party
engines too, within their [gaps](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/index.html#engine-gaps).
That detail makes it slower per frame than DPKT, as the
[engine benchmark](https://jarryshaw.github.io/PyPCAPKit/engines.html#engine-test-results)
measures. Another package suits some tasks better:

| Need | Use | Through `pcapkit` |
|---|---|---|
| Raw speed | [DPKT](https://dpkt.readthedocs.io) | `engine='dpkt'` |
| Sending, sniffing and interactive crafting | [Scapy](https://scapy.net) | `engine='scapy'` reads captures; sending and sniffing stay in Scapy |
| Wireshark's dissectors | [PyShark](https://kiminewt.github.io/pyshark) | `engine='pyshark'` |
| Cellular signalling, ASN.1 and CSN.1 | [pycrate](https://github.com/pycrate-org/pycrate) | Not an engine; with the `asn1` extra, `pcapkit` decodes its ASN.1 protocols through it |

[Choosing a packet library](https://jarryshaw.github.io/PyPCAPKit/choosing.html) has the
full list, and the other packages `pcapkit` runs as engines.

## Installation

```shell
pip install pypcapkit
```

Or from a clone of `develop` (a plain clone is the released `main`), for unreleased changes and
development:

```shell
git clone -b develop https://github.com/JarryShaw/PyPCAPKit.git
cd PyPCAPKit
pip install -e .
```

The optional features and the third-party engines install as extras, several at once if needed:

```shell
pip install "pypcapkit[DPKT,crypto]"
```

| Extra | Installs | For |
|---|---|---|
| `cli` | `emoji` | Emoji in the `--verbose` messages of `pcapkit-cli`, which are plain text without it |
| `crypto` | `cryptography>=3.4` and `gostcrypto==1.2.5` | Decrypting [ESP](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/esp.html#esp-algorithm-support) payloads, and verifying [AH](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ah.html) AES-CMAC-96, AES-XCBC-MAC-96 and AES-GMAC ICVs and [HIP](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/hip.html) signatures |
| `asn1` | `pycrate` | Decoding and constructing [3GPP and O-RAN application protocol](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ap.html), [SNMPv1](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv1.html), [SNMPv2c](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv2c.html) and [SNMPv3](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv3.html) messages and [DHCPv6](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dhcpv6.html)'s Kerberos options |
| `all` | The requirements of `cli`, `crypto` and `asn1` | Those features together, without any engine |
| `DPKT` | `dpkt` | Extracting with [`engine='dpkt'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.dpkt.DPKT) |
| `Scapy` | `scapy>=2.6.0` | Extracting with [`engine='scapy'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.scapy.Scapy) |
| `PyShark` | `pyshark` | Extracting with [`engine='pyshark'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pyshark.PyShark) |
| `PyPCAP` | `pypcap`, on Python 3.11 or older | Extracting with [`engine='pypcap'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pypcap.PyPCAP) |
| `PCAP_CT` | `pcap-ct>=1.3.0b3` and `libpcap>=1.11.0b29` | Extracting with [`engine='pcap_ct'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pcap_ct.PCAP_CT) |
| `PyPCAPFile` | `pypcapfile`, on Python 3.11 or older | Extracting with [`engine='pypcapfile'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pypcapfile.PyPCAPFile) |

`vendor`, `dev`, `docs` and `test` are for working on `pcapkit` itself, and are listed under
[Extras](https://jarryshaw.github.io/PyPCAPKit/#extras) in the documentation.

Some engines need more than `pip install` -- a `tshark` binary, a C compiler, `libpcap` headers, or
an older interpreter -- and `pypcap` and `pcap-ct` must not be installed together. The
[engine prerequisites](https://jarryshaw.github.io/PyPCAPKit/engines.html#engine-prerequisites)
give each constraint and its reason. Asking for an engine that cannot run here warns
with the cause and falls back to `pcapkit`'s own parser.

From conda, one package serves every platform and Python, with the core functionality alone:

```shell
conda install -c jarryshaw -c conda-forge pypcapkit
```

An optional feature takes its package from `pip` in that environment, such as `pip install pycrate`
for the 3GPP and O-RAN application protocols, SNMP and DHCPv6's Kerberos options, `cryptography`
for ESP decryption, HIP signatures and AH's AES-CMAC-96, AES-XCBC-MAC-96 and AES-GMAC,
`gostcrypto==1.2.5` for ESP's GOST suites, or `emoji` for the command line interface.

## Usage

```python
>>> import pcapkit
>>> extraction = pcapkit.extract('in.pcap')
>>> len(extraction.frame)
6
>>> frame = extraction.frame[0]
>>> str(frame.protochain)
'Ethernet:IPv6:ICMPv6'
>>> frame.info.time
datetime.datetime(2017, 11, 19, 15, 49, 5, 471719, tzinfo=datetime.timezone.utc)
>>> frame.payload.payload.src
IPv6Address('fe80::a6:87f9:2793:16ee')
```

The output is from the committed `examples/captures/in.pcap`.

Reassembly, flow tracing, the engine and the output are keyword arguments to the same
call. A report is written only when `dump` asks for one; flow tracing writes each
flow under `./tmp`, or the `fout` of a `TraceFlowOptions` passed as `traceflow`:

```python
>>> from pcapkit import DumpOptions
>>> scapy = pcapkit.extract('in.pcap', engine='scapy')
>>> reasm = pcapkit.extract('in.pcap', reassembly=['ipv6'])
>>> flows = pcapkit.extract('in.pcap', traceflow=['tcp'])
>>> len(flows.traceflow.tcp)
2
>>> report = pcapkit.extract('in.pcap', dump=DumpOptions(fout='out.json', format='json'))
```

More examples, including the command line interface, are in
[How to ...](https://jarryshaw.github.io/PyPCAPKit/demo.html).

## Supported Protocols

Grouped by layer, in the order the
[Protocol Family](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/index.html)
reference lists them. A row holds a family's base, then its members, or one cell
spanning both where there are none; FTP and FTP-DATA, siblings sharing no base, share
a cell. Each name is the `alias` read before a packet is parsed (`HTTP/1.x`), or the
class name for an abstract base or a member whose `alias` repeats its base's
(`NTPMessage`). The capture file records, and the fallbacks for a payload that is
unsupported or empty, are the
[auxiliary protocols](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/misc/index.html).

<table>
<tr><th>Layer</th><td colspan="2"><b>Protocol</b></td></tr>
<tr><td rowspan="18"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/index.html">Link</a></td><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/ethernet.html#pcapkit.protocols.link.ethernet.protocol.Ethernet">Ethernet</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/eap.html#pcapkit.protocols.link.eap.protocol.EAP">EAP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/eapol.html#pcapkit.protocols.link.eapol.protocol.EAPOL">EAPOL</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/arp.html#pcapkit.protocols.link.arp.protocol.ARP">ARP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/inarp.html#pcapkit.protocols.link.inarp.protocol.InARP">InARP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/frad.html#pcapkit.protocols.link.frad.protocol.FRAD">FRAD</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/gre.html#pcapkit.protocols.link.gre.protocol.GRE">GRE</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/ieee802_11.html#pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11">802.11</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/l2tp.html#pcapkit.protocols.link.l2tp.protocol.L2TP">L2TP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/l2f.html#pcapkit.protocols.link.l2f.protocol.L2F">L2F</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/l2tpv2.html#pcapkit.protocols.link.l2tpv2.protocol.L2TPv2">L2TPv2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/l2tpv3.html#pcapkit.protocols.link.l2tpv3.protocol.L2TPv3">L2TPv3</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/linux_sll.html#pcapkit.protocols.link.linux_sll.protocol.LinuxSLL">LinuxSLL</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/linux_sll1.html#pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1">LINUX_SLL</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/linux_sll2.html#pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2">LINUX_SLL2</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/llc.html#pcapkit.protocols.link.llc.protocol.LLC">LLC</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/loopback.html#pcapkit.protocols.link.loopback.protocol.Loopback">Loopback</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/mpls.html#pcapkit.protocols.link.mpls.protocol.MPLS">MPLS</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/netlink.html#pcapkit.protocols.link.netlink.protocol.Netlink">Netlink</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/ppp.html#pcapkit.protocols.link.ppp.protocol.PPP">PPP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/pppoe.html#pcapkit.protocols.link.pppoe.protocol.PPPoE">PPPoE</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/radiotap.html#pcapkit.protocols.link.radiotap.protocol.Radiotap">Radiotap</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/snap.html#pcapkit.protocols.link.snap.protocol.SNAP">SNAP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/vlan.html#pcapkit.protocols.link.vlan.protocol.VLAN">VLAN</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/c_tag.html#pcapkit.protocols.link.c_tag.protocol.C_Tag">C-Tag</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/link/s_tag.html#pcapkit.protocols.link.s_tag.protocol.S_Tag">S-Tag</a></td></tr>
<tr><td rowspan="6"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/index.html">Internet</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ip.html#pcapkit.protocols.internet.ip.protocol.IP">IP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv4.html#pcapkit.protocols.internet.ipv4.protocol.IPv4">IPv4</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv6.html#pcapkit.protocols.internet.ipv6.protocol.IPv6">IPv6</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv6_ext.html#pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext">IPv6-Ext</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv6_frag.html#pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag">IPv6-Frag</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv6_opts.html#pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts">IPv6-Opts</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipv6_route.html#pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route">IPv6-Route</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/hopopt.html#pcapkit.protocols.internet.hopopt.protocol.HOPOPT">HOPOPT</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/mh.html#pcapkit.protocols.internet.mh.protocol.MH">MH</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/hip.html#pcapkit.protocols.internet.hip.protocol.HIP">HIP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/shim6.html#pcapkit.protocols.internet.shim6.protocol.Shim6">Shim6</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipsec.html#pcapkit.protocols.internet.ipsec.protocol.IPsec">IPsec</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ah.html#pcapkit.protocols.internet.ah.protocol.AH">AH</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/esp.html#pcapkit.protocols.internet.esp.protocol.ESP">ESP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP">ICMP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/icmpv4.html#pcapkit.protocols.internet.icmpv4.protocol.ICMPv4">ICMPv4</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/icmpv6.html#pcapkit.protocols.internet.icmpv6.protocol.ICMPv6">ICMPv6</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/igmp.html#pcapkit.protocols.internet.igmp.protocol.IGMP">IGMP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/igmpv1.html#pcapkit.protocols.internet.igmpv1.protocol.IGMPv1">IGMPv1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/igmpv2.html#pcapkit.protocols.internet.igmpv2.protocol.IGMPv2">IGMPv2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/igmpv3.html#pcapkit.protocols.internet.igmpv3.protocol.IGMPv3">IGMPv3</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ipx.html#pcapkit.protocols.internet.ipx.protocol.IPX">IPX</a></td></tr>
<tr><td rowspan="5"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/index.html">Transport</a></td><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/dccp.html#pcapkit.protocols.transport.dccp.protocol.DCCP">DCCP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/sctp.html#pcapkit.protocols.transport.sctp.protocol.SCTP">SCTP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/t2.html#pcapkit.protocols.transport.t2.protocol.T2">T2</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/tcp.html#pcapkit.protocols.transport.tcp.protocol.TCP">TCP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/transport/udp.html#pcapkit.protocols.transport.udp.protocol.UDP">UDP</a></td></tr>
<tr><td rowspan="27"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/index.html">Application</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ap.html#pcapkit.protocols.application.ap.protocol.AP">AP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/s1ap.html#pcapkit.protocols.application.s1ap.protocol.S1AP">S1AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rua.html#pcapkit.protocols.application.rua.protocol.RUA">RUA</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/hnbap.html#pcapkit.protocols.application.hnbap.protocol.HNBAP">HNBAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/nbap.html#pcapkit.protocols.application.nbap.protocol.NBAP">NBAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/x2ap.html#pcapkit.protocols.application.x2ap.protocol.X2AP">X2AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/sabp.html#pcapkit.protocols.application.sabp.protocol.SABP">SABP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rna.html#pcapkit.protocols.application.rna.protocol.RNA">RNA</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/m2ap.html#pcapkit.protocols.application.m2ap.protocol.M2AP">M2AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/m3ap.html#pcapkit.protocols.application.m3ap.protocol.M3AP">M3AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/xwap.html#pcapkit.protocols.application.xwap.protocol.XwAP">XwAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ngap.html#pcapkit.protocols.application.ngap.protocol.NGAP">NGAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/xnap.html#pcapkit.protocols.application.xnap.protocol.XnAP">XnAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/f1ap.html#pcapkit.protocols.application.f1ap.protocol.F1AP">F1AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/e1ap.html#pcapkit.protocols.application.e1ap.protocol.E1AP">E1AP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/e2ap.html#pcapkit.protocols.application.e2ap.protocol.E2AP">E2AP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bgp.html#pcapkit.protocols.application.bgp.protocol.BGP">BGP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bgpv1.html#pcapkit.protocols.application.bgpv1.protocol.BGPv1">BGP-1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bgpv2.html#pcapkit.protocols.application.bgpv2.protocol.BGPv2">BGP-2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bgpv3.html#pcapkit.protocols.application.bgpv3.protocol.BGPv3">BGP-3</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bgpv4.html#pcapkit.protocols.application.bgpv4.protocol.BGPv4">BGP-4</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/cdp.html#pcapkit.protocols.application.cdp.protocol.CDP">CDP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ddp.html#pcapkit.protocols.application.ddp.protocol.DDP">DDP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dhcp.html#pcapkit.protocols.application.dhcp.protocol.DHCP">DHCP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/bootp.html#pcapkit.protocols.application.bootp.protocol.BOOTP">BOOTP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dhcpv4.html#pcapkit.protocols.application.dhcpv4.protocol.DHCPv4">DHCPv4</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dhcpv6.html#pcapkit.protocols.application.dhcpv6.protocol.DHCPv6">DHCPv6</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dns.html#pcapkit.protocols.application.dns.protocol.DNS">DNS</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/forces.html#pcapkit.protocols.application.forces.protocol.ForCES">ForCES</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/http.html#pcapkit.protocols.application.http.protocol.HTTP">HTTP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/httpv1.html#pcapkit.protocols.application.httpv1.protocol.HTTPv1">HTTP/1.x</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/httpv2.html#pcapkit.protocols.application.httpv2.protocol.HTTPv2">HTTP/2</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ftp.html#pcapkit.protocols.application.ftp.protocol.FTP">FTP</a> and <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ftp_data.html#pcapkit.protocols.application.ftp_data.protocol.FTP_DATA">FTP-DATA</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/imap.html#pcapkit.protocols.application.imap.protocol.IMAP">IMAP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/mqtt.html#pcapkit.protocols.application.mqtt.protocol.MQTT">MQTT</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/mqttv311.html#pcapkit.protocols.application.mqttv311.protocol.MQTTv311">MQTT v3.1.1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/mqttv5.html#pcapkit.protocols.application.mqttv5.protocol.MQTTv5">MQTT v5.0</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/nntp.html#pcapkit.protocols.application.nntp.protocol.NNTP">NNTP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ntp.html#pcapkit.protocols.application.ntp.protocol.NTP">NTP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ntp_message.html#pcapkit.protocols.application.ntp_message.protocol.NTPMessage">NTPMessage</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ntp_control.html#pcapkit.protocols.application.ntp_control.protocol.NTPControl">NTP Control Message</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ospf.html#pcapkit.protocols.application.ospf.protocol.OSPF">OSPF</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ospfv1.html#pcapkit.protocols.application.ospfv1.protocol.OSPFv1">OSPFv1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ospfv2.html#pcapkit.protocols.application.ospfv2.protocol.OSPFv2">OSPFv2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ospfv3.html#pcapkit.protocols.application.ospfv3.protocol.OSPFv3">OSPFv3</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/pop3.html#pcapkit.protocols.application.pop3.protocol.POP3">POP3</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/radius.html#pcapkit.protocols.application.radius.protocol.RADIUS">RADIUS</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rarp.html#pcapkit.protocols.application.rarp.protocol.RARP">RARP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/drarp.html#pcapkit.protocols.application.drarp.protocol.DRARP">DRARP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rip.html#pcapkit.protocols.application.rip.protocol.RIP">RIP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ripv1.html#pcapkit.protocols.application.ripv1.protocol.RIPv1">RIPv1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ripv2.html#pcapkit.protocols.application.ripv2.protocol.RIPv2">RIPv2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ripng.html#pcapkit.protocols.application.ripng.protocol.RIPng">RIPng</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rserpool.html#pcapkit.protocols.application.rserpool.protocol.RSerPool">RSerPool</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/asap.html#pcapkit.protocols.application.asap.protocol.ASAP">ASAP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/enrp.html#pcapkit.protocols.application.enrp.protocol.ENRP">ENRP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rsvp.html#pcapkit.protocols.application.rsvp.protocol.RSVP">RSVP</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/simco.html#pcapkit.protocols.application.simco.protocol.SIMCO">SIMCO</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/smtp.html#pcapkit.protocols.application.smtp.protocol.SMTP">SMTP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmp.html#pcapkit.protocols.application.snmp.protocol.SNMP">SNMP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv1.html#pcapkit.protocols.application.snmpv1.protocol.SNMPv1">SNMPv1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv2c.html#pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c">SNMPv2c</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/snmpv3.html#pcapkit.protocols.application.snmpv3.protocol.SNMPv3">SNMPv3</a></td></tr>
<tr><td colspan="2"><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ssh.html#pcapkit.protocols.application.ssh.protocol.SSH">SSH</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ssl.html#pcapkit.protocols.application.ssl.protocol.SSL">SSL</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/sslv2.html#pcapkit.protocols.application.sslv2.protocol.SSLv2">SSLv2</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/tls.html#pcapkit.protocols.application.tls.protocol.TLS">TLS</a> (<a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/sslv3.html#pcapkit.protocols.application.sslv3.protocol.SSLv3">SSLv3</a>), <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dtls.html#pcapkit.protocols.application.dtls.protocol.DTLS">DTLS</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/stp.html#pcapkit.protocols.application.stp.protocol.STP">STP</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/stpv0.html#pcapkit.protocols.application.stpv0.protocol.STPv0">STPv0</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/rstp.html#pcapkit.protocols.application.rstp.protocol.RSTP">RSTP</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/mstp.html#pcapkit.protocols.application.mstp.protocol.MSTP">MSTP</a></td></tr>
<tr><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/tali.html#pcapkit.protocols.application.tali.protocol.TALI">TALI</a></td><td><a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/taliv1.html#pcapkit.protocols.application.taliv1.protocol.TALIv1">TALIv1</a>, <a href="https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/taliv2.html#pcapkit.protocols.application.taliv2.protocol.TALIv2">TALIv2</a></td></tr>
</table>

RARP derives from ARP, in the link layer.

## Documentation

Pages of the [official documentation](https://jarryshaw.github.io/PyPCAPKit/) worth
knowing by name:

| Page | What is in it |
|---|---|
| [API reference](https://jarryshaw.github.io/PyPCAPKit/pcapkit/index.html) | Every module, protocol and constant |
| [Module structure](https://jarryshaw.github.io/PyPCAPKit/#module-structure) | What each subpackage is for |
| [Choosing a packet library](https://jarryshaw.github.io/PyPCAPKit/choosing.html) | Why `pcapkit`, and when another package suits better |
| [Engine comparison](https://jarryshaw.github.io/PyPCAPKit/engines.html) | Which engines exist, which Python versions they run on, what each needs installed, and measured speed per packet |
| [Engine support](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/index.html#engine-gaps) | What each engine does *not* support, and how the gap is surfaced |
| [Installation](https://jarryshaw.github.io/PyPCAPKit/#installation) | Extras and the local development setup |
| [Testing](https://jarryshaw.github.io/PyPCAPKit/contributing/testing.html) | Running the suite, and the sample captures it needs |
| [How to ...](https://jarryshaw.github.io/PyPCAPKit/demo.html) | Worked examples, library and CLI |
| [Extensions](https://jarryshaw.github.io/PyPCAPKit/ext.html) | Registering your own protocols, engines and dumpers |
| [Documentation versions](https://jarryshaw.github.io/PyPCAPKit/#documentation-versions) | Where `stable`, `latest` and each release's documentation are served |

The newest changelog entry is in
[CHANGELOG.md](https://github.com/JarryShaw/PyPCAPKit/blob/main/CHANGELOG.md), which links to
the full history; contribution guidelines are in
[CONTRIBUTING.md](https://github.com/JarryShaw/PyPCAPKit/blob/main/CONTRIBUTING.md).
