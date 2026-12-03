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

The extraction engines and plug-ins are optional extras:

```shell
pip install pypcapkit[DPKT]         # or Scapy, PyShark, PyPCAPFile, PyPCAP, PCAP_CT
pip install pypcapkit[crypto]       # ESP decryption, HIP signature verification; not on PyPy 3.12+
pip install pypcapkit[cli]          # command line interface
pip install pypcapkit[all]          # core addons only: cli + crypto + NGAP (pycrate); no crypto on PyPy 3.12+
```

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
for NGAP, `cryptography` for ESP decryption and HIP signatures, or `emoji` for the command line
interface.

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

Reassembly, TCP flow tracing, the engine and the output are keyword arguments to the
same call. A report is written only when `dump` asks for one; flow tracing writes each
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
