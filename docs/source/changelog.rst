.. The changelog's index. Every entry is its own document under
   ``changelog/``, one per final release (a pre- or post-release gets none);
   this page holds the preamble, a one- or
   two-line summary of each entry linking its page, and the toctree behind them.

   ``CHANGELOG.md`` at the repository root holds only the version being
   released, in Markdown, for the ``Create Release`` workflow's release body and
   the source distribution. ``util/changelog_md.py`` generates it from
   ``changelog/<version>.rst``, so this tree stays the single source.

   The toctree carries ``:hidden:`` because the summary list is this page's
   readable table of contents. ``util/changelog_md.py`` reads the toctree to
   find the newest entry (see its docstring), so it stays, newest-first, listing
   exactly the pages the summary list does.

=========
Changelog
=========

All notable changes to PyPCAPKit are recorded here.

.. note::

   Versions before 1.5.0 are reconstructed from the git history, so
   they summarise each release rather than enumerate every change. The record
   starts at 0.13.0 (2018-12-08); the earlier 0.x releases are not covered.

.. note::

   Post-releases (``X.Y.Z.postN``) are, from 1.0.1 onwards, automated
   publications of the weekly registry refresh: a bot regenerates the vendor
   constant enumerations under ``pcapkit.const`` from their upstream registries
   and bumps the version. They carry no library changes and are collapsed into
   one line per release below; one that did carry something real is called out.

Releases are listed newest first. :file:`CHANGELOG.md` at the repository root
carries only the version being released.

* **1.13.0** (unreleased) -- Dissectors for MPLS, T2, CDP, Shim6, RIP, BGP and RSVP,
  the ICMPv4 and ICMPv6 messages and Neighbor Discovery options a specification lays
  out decoded, UDP options read and reassembled, the JSONL, TOML and YAML formats
  written, and Python 3.11 and DictDumper 1.1 required.
  :doc:`Full changelog <changelog/1.13.0>`.

* **1.12.1** (2026-12-20) -- A bug-fix release: registrars refusing a key their
  field cannot hold and restoring what a raising call wrote, refused headers and
  lists warning nothing first, headers cut inside their options read short, and
  builders refusing another layout's keys. :doc:`Full changelog <changelog/1.12.1>`.

* **1.12.0** (2026-12-16) -- Dissectors for EAPOL and EAP, L2TPv3, L2F, MQTT, NNTP,
  SNMP and RADIUS, the RFC-specified SCTP payload protocols and the 3GPP and O-RAN
  application protocols, 802.11 Management frame bodies and PPP's remaining control
  protocols decoded, TLS key exchanges read by the negotiated cipher suite, and AH's
  AES-GMAC transforms verified. :doc:`Full changelog <changelog/1.12.0>`.

* **1.11.2** (2026-12-15) -- A bug-fix release: ``dictdumper`` required below 1,
  since DictDumper 1.0 rejects the keywords pcapkit passes its writers.
  :doc:`Full changelog <changelog/1.11.2>`.

* **1.11.1** (2026-12-14) -- A bug-fix release: an SSL 3.0 ``CertificateVerify``'s
  ``signature`` read and built behind the 2-octet length OpenSSL sends, and AH and
  ESP refusing an ``icv_length`` longer than their transform gives.
  :doc:`Full changelog <changelog/1.11.1>`.

* **1.11.0** (2026-12-14) -- Dissectors for SSH, NTP, IMAP and DHCPv6, AH's ICV and
  the CALIPSO option's Checksum verified, the remaining TLS extensions and handshake
  messages decoded, SCTP's over-DTLS payloads read as DTLS records and its
  associations traced as flows, and the GOST, Camellia and AES-XCBC transforms of
  ESP decrypted and verified. :doc:`Full changelog <changelog/1.11.0>`.

* **1.10.2** (2026-12-13) -- A bug-fix release: a HIP ``LOCATOR_SET`` whose Length is
  short of its locators reads them by their own lengths and warns, and an HTTP/2
  PRIORITY or HEADERS frame built from its model's names keeps its stream dependency.
  :doc:`Full changelog <changelog/1.10.2>`.

* **1.10.1** (2026-12-12) -- A bug-fix release: an option, parameter, chunk or block
  rebuilt from its parsed data model keeps the fields its builder names differently,
  PyShark labels Wireshark 5.0's ETW frames ``ETW2``, and a crawler run as a script
  writes and exits as ``pcapkit-vendor`` does.
  :doc:`Full changelog <changelog/1.10.1>`.

* **1.10.0** (2026-12-11) -- Dissectors for SMTP, POP3, DHCP and BOOTP, UDP and
  IP flows traced, the remaining ESP transforms and Extended Sequence Numbers
  decrypted, RFC rules warned of on a parse rather than refused, and
  ``PCAPKIT_MIMIC`` to follow Wireshark, dpkt or Scapy where each departs from an
  RFC. :doc:`Full changelog <changelog/1.10.0>`.

* **1.9.1** (2026-11-28) -- A bug-fix release: |cryptography|_ left out of the
  ``crypto`` and ``all`` extras on PyPy 3.12 and later, where no release of it
  imports, and two type-checking aliases spelled as Python 3.8 accepts them.
  :doc:`Full changelog <changelog/1.9.1>`.

* **1.9.0** (2026-11-28) -- Neighbor Discovery decoded in ICMPv6, dissectors for
  802.2 LLC and SNAP and the Spanning Tree Protocol family, SCTP user messages and
  TLS records split across TCP segments reassembled, HIP's HMACs and signatures
  verified, and :mod:`pcapkit.corekit`'s multi-word module names separated by
  underscores. :doc:`Full changelog <changelog/1.9.0>`.

* **1.8.1** (2026-11-27) -- A bug-fix release: OSPF split into a versioned family,
  with OSPFv3 read with its own 16-octet header and OSPFv1 with the registries of
  :rfc:`1131`, and Sync Develop pushing ``main`` into ``develop`` directly.
  :doc:`Full changelog <changelog/1.8.1>`.

* **1.8.0** (2026-11-26) -- Protocol parsing split from construction, with
  ``from_file`` and ``from_fields`` as the explicit pair and closed parse and
  build signatures, ``analyze`` dispatching as a frame does, and versioned
  documentation on Read the Docs. :doc:`Full changelog <changelog/1.8.0>`.

* **1.7.0** (2026-11-25) -- Dissectors for PPP, PPPoE and DNS, MLD, newer SCTP
  chunks and current TLS extensions decoded, a PCAP-NG writer, every registered
  reassembler and flow tracer fed, and grouped, keyword-only extraction and
  reassembly signatures. :doc:`Full changelog <changelog/1.7.0>`.

* **1.6.2** (2026-11-21) -- A registry and bug-fix release: new TLS extension
  types, the ``ETW2`` link type, new TCP and UDP port assignments, and a
  ``BufferError`` on closing a buffered reader under PyPy 3.12 fixed.
  :doc:`Full changelog <changelog/1.6.2>`.
* **1.6.1** (2026-11-05) -- A documentation release: vertical diagrams, new ones
  for the dispatch, extraction and reassembly paths, and a concision and accuracy
  sweep. :doc:`Full changelog <changelog/1.6.1>`.
* **1.6.0** (2026-11-05) -- Protocol pairs on a shared abstract base, dissectors
  for IGMP and DCCP, one package per protocol, and verified checksums.
  :doc:`Full changelog <changelog/1.6.0>`.
* **1.5.1** (2026-10-30) -- Fixed a double-escaping regression: ``dictdumper``
  0.8.5 fixed defects :mod:`pcapkit.dumpkit.common` had its own workarounds
  for, so the two stacked. :doc:`Full changelog <changelog/1.5.1>`.
* **1.5.0** (2026-10-29) -- The largest release since 1.0, and the first
  recorded here as it happened rather than reconstructed: more extraction
  engines, ESP with payload decryption, SCTP and NGAP over SCTP,
  and a logger that no longer hijacks the consumer's. :doc:`Full changelog
  <changelog/1.5.0>`.
* **1.4.1** (2026-08-22) -- Release engineering only -- no library behaviour
  changed: a new unit-test CI workflow gates the packaging, vendor-cron
  and documentation workflows, the vendor cron refuses to publish when the
  registry update itself failed, and unit-test compatibility on Python 3.10
  was fixed. :doc:`Full changelog <changelog/1.4.1>`.
* **1.4.0** (2026-08-21) -- The first release in nearly two years to carry
  code changes, and the first with a test suite, covering the core kit, the
  extraction engines, reassembly, flow tracing, the protocol schemas, the CLI
  and the utility modules. :doc:`Full changelog <changelog/1.4.0>`.
* **1.3.5** (2024-11-16) -- Fixed a regression, introduced by 1.3.4, that
  mis-decoded every TCP and UDP frame under IPv4/IPv6 as raw payload -- skip
  1.3.4 entirely. :doc:`Full changelog <changelog/1.3.5>`.
* **1.3.4** (2024-11-14) -- Fixed IPv6 Routing header length handling and
  extension-header chain extraction (:issue:`218`), but introduced the
  transport-layer regression fixed in 1.3.5 -- upgrade past this version
  rather than to it. :doc:`Full changelog <changelog/1.3.4>`.
* **1.3.3** (2024-11-03) -- Fixed PCAP reading from the CLI and library
  (:issue:`240`) and a source install broken by ``setup.py`` (:issue:`221`); 1.3.2 was
  never released. :doc:`Full changelog <changelog/1.3.3>`.
* **1.3.1** (2023-12-21) -- Renamed ``register_port()`` to
  ``register_apptype()`` with no alias left behind, and revised the
  documentation across ``pcapkit.protocols``, ``pcapkit.corekit`` and
  ``pcapkit.dumpkit``; ``1.3.1.post8`` fixed PCAP output during flow tracing
  (:issue:`180`). :doc:`Full changelog <changelog/1.3.1>`.
* **1.3.0** (2023-10-04) -- A redesign of the extension points onto
  metaclasses, adding ``ModuleDescriptor`` so a registry entry can name a
  module and class imported lazily on first use. :doc:`Full changelog
  <changelog/1.3.0>`.
* **1.2.2** (2023-09-14) -- Fixed extraction failing outright (:issue:`166`).
  :doc:`Full changelog <changelog/1.2.2>`.
* **1.2.1** (2023-08-27) -- Fixed bugs in ``SeekableReader`` introduced one
  day earlier in 1.2.0. :doc:`Full changelog <changelog/1.2.1>`.
* **1.2.0** (2023-08-26) -- Added streaming input through
  ``SeekableReader``, so a capture can be read from ``stdin`` or a pipe
  (:issue:`156`). :doc:`Full changelog <changelog/1.2.0>`.
* **1.1.1** (2023-08-15) -- Fixed reassembly, broken since 1.0.0 (:issue:`155`),
  ``AppType`` enumeration lookups, ``typing.TypeAlias`` compatibility on older
  interpreters, the flow-tracing output file name, and ``Schema`` dumping through
  a custom dumper. :doc:`Full changelog <changelog/1.1.1>`.
* **1.1.0** (2023-07-09) -- Rebuilt the schema and field classes on
  metaclasses, with ``EnumSchema`` for enum-dispatched schemas, and revised
  the IPv4, HOPOPT, IPv6-Opts, IPv6-Route, HIP, MH, TCP, HTTP/2 and PCAP-NG
  schemas onto them. :doc:`Full changelog <changelog/1.1.0>`.
* **1.0.3** (2023-06-29) -- Added the IANA service-name and port registry as
  the ``AppType`` enumeration [:rfc:`6335`], wiring TCP and UDP parsing to
  resolve ports to service names. :doc:`Full changelog <changelog/1.0.3>`.
* **1.0.2** (2023-06-05) -- Added Mobility Header parsing and construction
  [:rfc:`6275`], and fixed ``pcapkit.extract`` failing on interpreters where
  ``decimal.localcontext`` takes no keyword arguments (:issue:`139`). :doc:`Full
  changelog <changelog/1.0.2>`.
* **1.0.1** (2023-05-14) -- Changed ``Info`` and ``Schema`` subclasses to
  finalise at class creation rather than on each instantiation, a straight
  runtime saving on parsing. :doc:`Full changelog <changelog/1.0.1>`.
* **1.0.0** (2023-05-09) -- The 1.0 rewrite: parsing and construction became
  one declarative schema and field definition per protocol, the extraction
  backend became pluggable (with PCAP-NG support and the DPKT, Scapy and
  PyShark engines), and roughly 55,000 lines added and 15,000 removed across
  617 files.
  :doc:`Full changelog <changelog/1.0.0>`.
* **0.16.3** (2022-10-31) -- Fixed import crashes on some interpreters (:issue:`114`,
  :issue:`116`), the reassembly property caches, and README rendering for PyPI; the
  build chain was revised. :doc:`Full changelog <changelog/0.16.3>`.
* **0.16.2** (2022-08-03) -- Fixed ``Info`` ``__init__`` generation for
  classes without annotations (:issue:`113`), and the IP reassembly algorithm (:issue:`82`).
  :doc:`Full changelog <changelog/0.16.2>`.
* **0.16.1** (2022-06-07) -- Changed warnings to raise through
  ``pcapkit.utilities.warnings`` instead of ``warnings.warn`` directly, and
  warn on a missing optional CLI or vendor dependency too. :doc:`Full
  changelog <changelog/0.16.1>`.
* **0.16.0** (2022-05-31) -- A project-wide revision and the last release of
  the pre-1.0 design: type annotations and linter compliance throughout,
  protocol classes separated from their data models, and
  ``pcapkit.foundation.registry`` for subscribing protocols by name. :doc:`Full
  changelog <changelog/0.16.0>`.
* **0.15.5** (2020-10-11) -- Added a fallback encoder so ``DictDumper`` no
  longer raises on data it cannot encode (:issue:`65`). :doc:`Full changelog
  <changelog/0.15.5>`.
* **0.15.4** (2020-08-28) -- Fixed the missing ``stacklevel`` attribute on
  ``pcapkit.utilities`` (:issue:`58`); Travis CI was set up. :doc:`Full changelog
  <changelog/0.15.4>`.
* **0.15.3** (2020-08-17) -- Fixed ARP parsing (:issue:`55`), and added logging
  through a ``pcapkit`` logger. :doc:`Full changelog <changelog/0.15.3>`.
* **0.15.2** (2020-06-27) -- Added a register interface on the protocol
  classes and on ``pcapkit.foundation.analysis``, so both extend without
  patching the library, and fixed flow-tracing output consistency. :doc:`Full
  changelog <changelog/0.15.2>`.
* **0.15.1** (2020-06-18) -- Maintenance release: revised the constant
  enumerations and the vendor crawlers that generate them. :doc:`Full
  changelog <changelog/0.15.1>`.
* **0.15.0** (2020-06-07) -- Merged the parsing and construction logic so a
  protocol is no longer implemented twice, added full API documentation, and
  fixed the ``DictDumper`` dependency (:issue:`37`, :issue:`40`). :doc:`Full changelog
  <changelog/0.15.0>`.
* **0.14.5** (2019-10-24) -- Added a CLI for the vendor crawlers, and
  deferred vendor imports so the crawler dependencies are not needed just to
  import ``pcapkit``. :doc:`Full changelog <changelog/0.14.5>`.
* **0.14.4** (2019-09-01) -- Shipped the vendor crawler scripts in the
  distribution, and split the CLI and vendor dependencies into separate
  ``setup.py`` extras. :doc:`Full changelog <changelog/0.14.4>`.
* **0.14.3** (2019-08-08) -- Fixed reported bugs (:issue:`29`, :pr:`30`) and a Wikipedia
  block that broke a vendor crawler; the constant enumerations and sample
  output were regenerated. :doc:`Full changelog <changelog/0.14.3>`.
* **0.14.2** (2019-03-28) -- Fixed the exception classes and the TCP
  reassembly algorithm. :doc:`Full changelog <changelog/0.14.2>`.
* **0.14.1** (2019-03-07) -- Added the ``PCAPKIT_DEVMODE`` environment
  variable, turning on development-mode behaviour without a code change.
  :doc:`Full changelog <changelog/0.14.1>`.
* **0.14.0** (2019-03-02) -- Changed the TCP reassembly pipeline to handle
  the RST flag, and added Docker build files. :doc:`Full changelog
  <changelog/0.14.0>`.
* **0.13.3** (2019-02-26) -- Fixed numeric literals in the constant modules
  incompatible with Python 3.5. :doc:`Full changelog <changelog/0.13.3>`.
* **0.13.2** (2019-01-24) -- Maintenance release: updated the ``tbtrim``
  dependency. :doc:`Full changelog <changelog/0.13.2>`.
* **0.13.1** (2019-01-23) -- Added ``tbtrim`` to trim ``pcapkit``'s own
  frames out of tracebacks through a custom ``excepthook``, and fixed
  compatibility issues via a new ``pcapkit.utilities.compat`` module.
  :doc:`Full changelog <changelog/0.13.1>`.
* **0.13.0** (2018-12-08) -- No library changes -- a licence and packaging
  metadata refresh. :doc:`Full changelog <changelog/0.13.0>`.

.. toctree::
   :hidden:
   :maxdepth: 1

   changelog/1.13.0
   changelog/1.12.1
   changelog/1.12.0
   changelog/1.11.2
   changelog/1.11.1
   changelog/1.11.0
   changelog/1.10.2
   changelog/1.10.1
   changelog/1.10.0
   changelog/1.9.1
   changelog/1.9.0
   changelog/1.8.1
   changelog/1.8.0
   changelog/1.7.0
   changelog/1.6.2
   changelog/1.6.1
   changelog/1.6.0
   changelog/1.5.1
   changelog/1.5.0
   changelog/1.4.1
   changelog/1.4.0
   changelog/1.3.5
   changelog/1.3.4
   changelog/1.3.3
   changelog/1.3.1
   changelog/1.3.0
   changelog/1.2.2
   changelog/1.2.1
   changelog/1.2.0
   changelog/1.1.1
   changelog/1.1.0
   changelog/1.0.3
   changelog/1.0.2
   changelog/1.0.1
   changelog/1.0.0
   changelog/0.16.3
   changelog/0.16.2
   changelog/0.16.1
   changelog/0.16.0
   changelog/0.15.5
   changelog/0.15.4
   changelog/0.15.3
   changelog/0.15.2
   changelog/0.15.1
   changelog/0.15.0
   changelog/0.14.5
   changelog/0.14.4
   changelog/0.14.3
   changelog/0.14.2
   changelog/0.14.1
   changelog/0.14.0
   changelog/0.13.3
   changelog/0.13.2
   changelog/0.13.1
   changelog/0.13.0
