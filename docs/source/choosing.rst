.. Why to choose pcapkit, and when another package suits better, including packages
   pcapkit does not run. ``engines.rst`` compares only the engines, and README.md's
   *Why PyPCAPKit* section is the short form of this page.

Choosing a Packet Library
=========================

:mod:`pcapkit` reads a capture into a typed record of every field and builds packets
from the same records. Where a task needs speed, live traffic or Wireshark's breadth
instead, another package suits better, and several of them run as engines behind
:func:`~pcapkit.interface.core.extract`.

Why PyPCAPKit
-------------

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Strength
     - What it gives
   * - Typed records
     - Each layer parses into a :term:`data model`, an
       :class:`~pcapkit.corekit.infoclass.Info` holding each field as a typed value:
       an address as an :class:`~ipaddress.IPv6Address`, a code as its
       :mod:`registry <pcapkit.const>` enumeration.
   * - Building as well as parsing
     - A protocol class builds a packet from the keywords of its ``make()``, or from a
       data model through :meth:`~pcapkit.protocols.protocol.Protocol.from_data`, on
       the path parsing takes (:doc:`pcapkit/protocols/protocol`). The test suite holds
       each round trip to reproducing its input exactly, and records any that does not
       as a defect (:ref:`test-coverage`).
   * - RFC scope
     - Each field is read as its RFC or IANA registry defines it, with no superset
       decoding (:ref:`rfc-conformance`), and :mod:`pcapkit.vendor` regenerates the
       registries in :mod:`pcapkit.const` from upstream.
   * - Mimic Mode
     - :envvar:`PCAPKIT_MIMIC` makes the parser follow Wireshark, DPKT or Scapy
       wherever that tool departs from an RFC (:ref:`mimic-mode`).
   * - Reassembly and flow tracing
     - :mod:`pcapkit.foundation.reassembly` rebuilds datagrams split across frames,
       :mod:`pcapkit.foundation.analysis` parses what it rebuilt, and
       :mod:`pcapkit.foundation.traceflow` follows flows, on a third-party engine's
       frames too, within :ref:`its gaps <engine-gaps>`.
   * - Choice of engine
     - ``engine=`` picks the parser behind :func:`~pcapkit.interface.core.extract`
       (:doc:`engines`).
   * - Output
     - ``dump=`` writes a tree, JSON, JSON Lines, plist, TOML or YAML report, or, on
       the default engine, a PCAP or PCAP-NG file (:mod:`pcapkit.dumpkit`).
   * - Extensions
     - Protocols, engines, dumpers, reassemblers and flow tracers of your own plug
       in from outside the library (:doc:`ext`).

When to Use Another Package
---------------------------

Each row says what the package offers, from its own documentation, and how to reach
it through :mod:`pcapkit` where it runs as an engine. An engine installs as the extra
of its name, such as ``pip install "pypcapkit[DPKT]"`` (:ref:`extras`). The
third-party engines are best effort: they support less than the :term:`default engine`
(:ref:`engine-gaps`) and need not match it (:issue:`1687`).

.. list-table::
   :header-rows: 1
   :widths: 14 43 43

   * - Package
     - Offers
     - Through :mod:`pcapkit`
   * - `DPKT`_
     - Speed: fast, simple parsing and building of the basic TCP/IP protocols
       (`README <https://github.com/kbandla/dpkt>`__).
     - ``extract(fin, engine='dpkt')`` yields DPKT's own packets, which reassembly,
       flow tracing and every report but PCAP and PCAP-NG read.
   * - `Scapy`_
     - Forging packets, sending them on the wire, sniffing an interface, matching
       requests to replies, and interactive use
       (`introduction <https://scapy.readthedocs.io/en/latest/introduction.html>`__).
       :mod:`pcapkit` reads captures, from a file or a stream, and sends nothing.
     - ``extract(fin, engine='scapy')`` yields Scapy's own packets, as for DPKT.
   * - `PyShark`_
     - Wireshark's dissectors, every one installed, over a capture file or a live
       interface, through :program:`tshark`
       (`README <https://github.com/KimiNewt/pyshark>`__).
     - ``extract(fin, engine='pyshark')``, with :program:`tshark` installed and on
       Python 3.13 or older (:ref:`engine-prerequisites`). The default engine with
       :envvar:`PCAPKIT_MIMIC` set to ``wireshark`` follows Wireshark where it departs
       from an RFC, but still reads only the protocols :mod:`pcapkit` dissects.
   * - |pycrate|_
     - Encoders and decoders for many protocols and file formats, most of them
       cellular signalling, with an ASN.1 compiler, a CSN.1 runtime and the 3GPP NAS
       formats (`README <https://github.com/pycrate-org/pycrate>`__).
     - Not an engine. :mod:`pcapkit` uses its codecs rather than writing its own
       (:issue:`3106`): with the ``asn1`` extra, the
       :doc:`3GPP and O-RAN application protocols <pcapkit/protocols/application/ap>`,
       SNMP and DHCPv6's Kerberos options decode and build through it.
   * - `PyPCAP`_ and `pcap-ct`_
     - Driving :manpage:`libpcap(3)` from an object-oriented wrapper, whose README
       example sniffs an interface (`PyPCAP <https://github.com/pynetwork/pypcap>`__,
       `pcap-ct <https://github.com/karpierz/pcap-ct>`__). pcap-ct is pure Python
       and implements PyPCAP 1.2.3's interface.
     - ``engine='pypcap'``, on Python 3.11 or older, or ``engine='pcap_ct'``. They
       dissect nothing and yield raw ``(timestamp, bytes)`` pairs. Install only one
       of the two.
   * - `PyPCAPFile`_
     - A pure-Python reader of libpcap savefiles, with basic Ethernet, Wi-Fi and IPv4
       parsing (`README <https://github.com/kisom/pypcapfile>`__).
     - ``engine='pypcapfile'``, on Python 3.11 or older. It has no IPv6 or SCTP
       decoder.

Performance
-----------

The :term:`default engine` is slower per frame than DPKT because it builds a typed
record of every field, as :ref:`engine-test-results` on :doc:`engines` measures. On the
default engine, ``layer=`` or ``protocol=`` stops dissection early.
