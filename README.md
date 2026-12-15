# PyPCAPKit -- Comprehensive Network Packet Analysis Library

> For technical and maintenance information, see the
> **[Official Documentation](https://jarryshaw.github.io/PyPCAPKit/)**.

PyPCAPKit is an open-source Python library for parsing, constructing and analysing
network packets and [PCAP](https://en.wikipedia.org/wiki/Pcap) files, with
[DictDumper](https://github.com/JarryShaw/DictDumper) as its output dumper.

Compared with [Scapy](https://scapy.net), [DPKT](https://dpkt.readthedocs.io) and
[PyShark](https://kiminewt.github.io/pyshark), `pcapkit` reports more detail about each
packet through a more *Pythonic* interface. Where that depth is not needed, the same
interface drives those tools as third-party extraction engines.

Requires **Python 3.8** or later. CI supports 3.11 to 3.15, and tests the end-of-life
3.8 to 3.10 without letting a failure block anything. Their warnings and failures are
reported in the [CI reports](https://github.com/JarryShaw/PyPCAPKit/discussions/categories/ci-reports)
discussions.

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
| `crypto` | `cryptography>=3.4`, capped `<46` on PyPy older than 3.11, and `gostcrypto==1.2.5` | Decrypting [ESP](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/esp.html#esp-algorithm-support) payloads, and verifying [AH](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/ah.html) AES-CMAC-96 and AES-XCBC-MAC-96 ICVs and [HIP](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/internet/hip.html) signatures |
| `asn1` | `pycrate` | Decoding and constructing [3GPP and O-RAN application protocol](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/ap.html) messages and [DHCPv6](https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/application/dhcpv6.html)'s Kerberos options |
| `all` | The requirements of `cli`, `crypto` and `asn1` | Those features together, without any engine |
| `DPKT` | `dpkt` | Extracting with [`engine='dpkt'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.dpkt.DPKT) |
| `Scapy` | `scapy>=2.6.0` | Extracting with [`engine='scapy'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.scapy.Scapy) |
| `PyShark` | `pyshark` | Extracting with [`engine='pyshark'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pyshark.PyShark) |
| `PyPCAP` | `pypcap`, on Python 3.11 or older | Extracting with [`engine='pypcap'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pypcap.PyPCAP) |
| `PCAP_CT` | `pcap-ct>=1.3.0b3` and `libpcap>=1.11.0b29`, on Python 3.10 or later | Extracting with [`engine='pcap_ct'`](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/3rdparty.html#pcapkit.foundation.engines.pcap_ct.PCAP_CT) |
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
for the 3GPP application protocols and DHCPv6's Kerberos options, `cryptography` for ESP decryption, HIP signatures and
AH's AES-CMAC-96 and AES-XCBC-MAC-96, `gostcrypto==1.2.5` for ESP's GOST suites, or `emoji` for
the command line interface.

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

## Documentation

Pages of the [official documentation](https://jarryshaw.github.io/PyPCAPKit/) worth
knowing by name:

| Page | What is in it |
|---|---|
| [API reference](https://jarryshaw.github.io/PyPCAPKit/pcapkit/index.html) | Every module, protocol and constant |
| [Module structure](https://jarryshaw.github.io/PyPCAPKit/#module-structure) | What each subpackage is for |
| [Engine comparison](https://jarryshaw.github.io/PyPCAPKit/engines.html) | Which engines exist, which Python versions they run on, what each needs installed, and measured speed per packet |
| [Engine support](https://jarryshaw.github.io/PyPCAPKit/pcapkit/foundation/engines/index.html#engine-gaps) | What each engine does *not* support, and how the gap is surfaced |
| [Installation](https://jarryshaw.github.io/PyPCAPKit/#installation) | Extras and the local development setup |
| [Testing](https://jarryshaw.github.io/PyPCAPKit/contributing/testing.html) | Running the suite, and the sample captures it needs |
| [How to ...](https://jarryshaw.github.io/PyPCAPKit/demo.html) | Worked examples, library and CLI |
| [Extensions](https://jarryshaw.github.io/PyPCAPKit/ext.html) | Registering your own protocols, engines and dumpers |
| [Documentation versions](https://jarryshaw.github.io/PyPCAPKit/#documentation-versions) | Where `stable`, `latest` and each release's documentation are served |

The newest changelog entry is in [CHANGELOG.md](CHANGELOG.md), which links to the
full history; contribution guidelines are in [CONTRIBUTING.md](CONTRIBUTING.md).
