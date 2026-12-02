Engine Support
==============

.. module:: pcapkit.foundation.engines

:mod:`pcapkit.foundation.engines` holds the extraction engines of
:mod:`pcapkit`: the built-in PCAP and `PCAP-NG`_ readers, and the
`Scapy`_, `PyShark`_, `DPKT`_, `PyPCAP`_, `pcap-ct`_ and `PyPCAPFile`_
3rd party engines.

.. seealso::

   :doc:`../../../ext`, on customisation and extension.

.. toctree::
   :maxdepth: 2

   engine
   builtin
   3rdparty

Every engine subclasses :class:`~pcapkit.foundation.engines.engine.EngineBase`,
parsing the input file and extracting its packets:

.. mermaid::

   flowchart TD
       A{{EngineMeta}} -.->|metaclass| B(EngineBase)

       subgraph built-in [Built-in Engines]
           direction TB

           PCAP
           PCAPNG
           PCAP ~~~ PCAPNG
       end
       B --> built-in

       subgraph third-party [3rd Party Engines]
           direction TB

           Scapy
           DPKT
           PyShark
           PyPCAP
           PCAP_CT
           PyPCAPFile
           Scapy ~~~ DPKT ~~~ PyShark ~~~ PyPCAP ~~~ PCAP_CT ~~~ PyPCAPFile
       end
       B --> third-party

       B --> C(Engine)
       C --> D([user customisation ...])

       click A "engine.html#pcapkit.foundation.engines.engine.EngineMeta"
       click B "engine.html#pcapkit.foundation.engines.engine.EngineBase"
       click C "engine.html#pcapkit.foundation.engines.engine.Engine"
       click D "../../../ext.html#extractor-engines"

       click PCAP "builtin.html#pcapkit.foundation.engines.pcap.PCAP"
       click PCAPNG "builtin.html#pcapkit.foundation.engines.pcapng.PCAPNG"

       click Scapy "3rdparty.html#pcapkit.foundation.engines.scapy.Scapy"
       click DPKT "3rdparty.html#pcapkit.foundation.engines.dpkt.DPKT"
       click PyShark "3rdparty.html#pcapkit.foundation.engines.pyshark.PyShark"
       click PyPCAP "3rdparty.html#pcapkit.foundation.engines.pypcap.PyPCAP"
       click PCAP_CT "3rdparty.html#pcapkit.foundation.engines.pcap_ct.PCAP_CT"
       click PyPCAPFile "3rdparty.html#pcapkit.foundation.engines.pypcapfile.PyPCAPFile"

An engine that cannot do all :class:`~pcapkit.foundation.extraction.Extractor`
offers says so rather than quietly doing less, unless its row says otherwise:

+-----------------------------------------------------------------+---------------------------------------------------------------+
| Engine                                                          | Gap, and how it is surfaced                                   |
+=================================================================+===============================================================+
| :class:`~pcapkit.foundation.engines.pyshark.PyShark`            | no reassembly unless an adapter is registered, and no trace   |
|                                                                 | ``analyze``, since it reports dissected fields rather than    |
|                                                                 | octets -- each disabled with an                               |
|                                                                 | :class:`~pcapkit.utilities.warnings.AttributeWarning`         |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pypcap.PyPCAP`              | no protocol dissection at all, hence no reassembly and no     |
|                                                                 | flow tracing unless an adapter is registered -- both          |
|                                                                 | otherwise disabled with an                                    |
|                                                                 | :class:`~pcapkit.utilities.warnings.AttributeWarning`; PCAP   |
|                                                                 | savefiles on disk only, otherwise                             |
|                                                                 | :exc:`~pcapkit.utilities.exceptions.FormatError` /            |
|                                                                 | :exc:`~pcapkit.utilities.exceptions.UnsupportedCall`          |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT`            | the same gaps as                                              |
|                                                                 | :class:`~pcapkit.foundation.engines.pypcap.PyPCAP` above --   |
|                                                                 | it reads the same interface, so no dissection, no reassembly  |
|                                                                 | and no flow tracing unless an adapter is registered, and PCAP |
|                                                                 | savefiles on disk only                                        |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile`      | no IPv6 or SCTP decoder, hence no IPv6 or SCTP reassembly --  |
|                                                                 | each disabled with an                                         |
|                                                                 | :class:`~pcapkit.utilities.warnings.AttributeWarning`, and    |
|                                                                 | :func:`~pcapkit.toolkit.pypcapfile.ipv6_reassembly` raises;   |
|                                                                 | TCP over IPv6 straight over Ethernet is left out of TCP       |
|                                                                 | reassembly and flow tracing, with an                          |
|                                                                 | :class:`~pcapkit.utilities.warnings.AttributeWarning` once    |
|                                                                 | per capture, and TCP behind a VLAN tag, in a tunnel or behind |
|                                                                 | an extension header (an IPv6 one, or AH in IPv4) without one, |
|                                                                 | as IPv6 is out of UDP and IP flow tracing; PCAP savefiles     |
|                                                                 | only, otherwise                                               |
|                                                                 | :exc:`~pcapkit.utilities.exceptions.FormatError`              |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.dpkt.DPKT`                  | TCP or UDP in an IP-in-IP tunnel, or behind an AH or IPv6     |
|                                                                 | extension header carried in IPv4, is left out of TCP          |
|                                                                 | reassembly and TCP or UDP flow tracing, and IPv4 carried in   |
|                                                                 | IPv6, or IPv6 in IPv4, out of IP reassembly, and, behind some |
|                                                                 | stacks of VLAN tags whose layers `DPKT`_'s own lengths        |
|                                                                 | misplace (:issue:`1646`), the SCTP chunks after a non-DATA    |
|                                                                 | chunk whose Length is no multiple of four out of SCTP         |
|                                                                 | reassembly, all without a warning; a frame `DPKT`_ cannot     |
|                                                                 | decode is kept raw, with a                                    |
|                                                                 | :class:`~pcapkit.utilities.warnings.DPKTWarning`, and is      |
|                                                                 | neither reassembled nor traced                                |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.scapy.Scapy`                | reads IPv6 only as far as `Scapy`_ dissects it, without a     |
|                                                                 | warning: behind a BSD loopback header only at the family      |
|                                                                 | Scapy binds it to on the host it runs on, and no TCP or       |
|                                                                 | Fragment header behind an AH, Mobility, HIP or Shim6 header;  |
|                                                                 | and SCTP chunks, again without one, only up to a chunk Scapy  |
|                                                                 | has no class for, and no further than any chunk it reads at a |
|                                                                 | length other than its Length padded to four octets, such as a |
|                                                                 | PAD chunk whose Length is no multiple of four                 |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.dpkt.DPKT`,                 | no DTLS reassembly, since                                     |
| :class:`~pcapkit.foundation.engines.scapy.Scapy` and            | :func:`~pcapkit.toolkit.pcap.dtls_reassembly` reads           |
| :class:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile`      | :mod:`pcapkit`'s own DTLS layer -- disabled with an           |
|                                                                 | :class:`~pcapkit.utilities.warnings.AttributeWarning`         |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.dpkt.DPKT`,                 | no PCAP or PCAP-NG output, since each frame reaches the       |
| :class:`~pcapkit.foundation.engines.scapy.Scapy`,               | writer as a plain :obj:`dict` -- ``json`` is written          |
| :class:`~pcapkit.foundation.engines.pyshark.PyShark`,           | instead, with a                                               |
| :class:`~pcapkit.foundation.engines.pypcap.PyPCAP`,             | :class:`~pcapkit.utilities.warnings.FormatWarning`            |
| :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` and        |                                                               |
| :class:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile`      |                                                               |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pcapng.PCAPNG`              | no PCAP output for a PCAP-NG input, which declares its link   |
|                                                                 | type and timestamp resolution per interface --                |
|                                                                 | :exc:`~pcapkit.utilities.exceptions.FormatError`              |
+-----------------------------------------------------------------+---------------------------------------------------------------+

.. _mimic-mode:

Mimic Mode
----------

Where an engine departs from an RFC that :mod:`pcapkit` honours, :mod:`pcapkit`
follows the RFC unless :envvar:`PCAPKIT_MIMIC`
(:data:`~pcapkit.utilities.config.MIMIC`) names that engine: ``wireshark``,
``dpkt`` or ``scapy``. Set, each site below follows the named engine's
behaviour, as its row for that value says, on read and on build, on every engine
that reaches it: a reassembly site on every engine feeding that reassembly, a
dissector site wherever :mod:`pcapkit`'s own dissector parses or builds. The
owner ruled on :issue:`3214` that one switch covers every site where Wireshark
departs from such an RFC (:issue:`3224`), on :issue:`3230` that one variable
names the engine, so two engines never claim one site, and on :issue:`3234` that
it mimics that engine in full. Wireshark's files are named within its
:file:`epan/` or :file:`wiretap/` tree, `DPKT`_'s and `Scapy`_'s within their packages. The rules the
switch follows, and how a site refuses under its RFC, are on :ref:`rfc-conformance`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - SCTP reassembly, :func:`~pcapkit.toolkit.pcap._sctp_stops`
     - unset
     - an unrecognized chunk type whose highest-order two bits are ``00`` or
       ``01`` stops the reading of the packet's chunks
       (:rfc:`9260#section-3.2`)
   * -
     - ``wireshark``
     - every chunk is read, as ``dissect_sctp_chunks`` reads them, an
       unrecognized one through ``dissect_unknown_chunk``
       (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - every chunk is read, as ``SCTP.unpack`` reads them
       (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - a chunk type Scapy has no class for stops the reading, as
       ``_SCTPChunkGuessPayload.default_payload_class`` reads it and every
       chunk after it as raw data (:file:`scapy/layers/sctp.py`,
       :data:`~pcapkit.toolkit.pcap._SCAPY_SCTP_CHUNKS`)
   * - IPv4 reassembly, a whole datagram, :attr:`IP.__isolate_atomic__
       <pcapkit.foundation.reassembly.ip.reassembly.IP.__isolate_atomic__>`
     - unset
     - one with **DF** clear releases the buffer its BUFID names
       (:rfc:`791#section-3.2`); one with **DF** set is atomic, its
       Identification ignored (:rfc:`6864#section-4.1`)
   * -
     - ``wireshark``
     - it releases nothing: ``dissect_ip_v4`` calls ``fragment_add_check`` only
       under **MF** or a non-zero offset (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing: ``IP.unpack`` reads each
       fragment on its own (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it releases nothing: ``_defrag_ip_pkt`` buffers a datagram only under
       **MF** or a non-zero offset (:file:`scapy/layers/inet.py`)
   * - IPv6 reassembly, :attr:`IPv6.__isolate_atomic__
       <pcapkit.foundation.reassembly.ipv6.reassembly.IPv6.__isolate_atomic__>`
     - unset
     - an atomic fragment is reassembled in isolation, and the buffer its
       BUFID names is kept (:rfc:`6946#section-4`)
   * -
     - ``wireshark``
     - an atomic fragment is ignored, as a whole IPv4 datagram is:
       ``dissect_fraghdr`` reassembles a fragment only under a non-zero offset
       or **M** (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing: ``IP6.unpack`` reads each
       fragment on its own (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - an atomic fragment joins the buffer its BUFID names, as any other
       fragment does: ``defragment6`` groups fragments by Identification and
       never reads **M** (:file:`scapy/layers/inet6.py`), so it ends the
       datagram no sooner than the furthest octet received
   * - IPv4 and IPv6 reassembly, a ``timeout`` left out
     - unset
     - a buffer is abandoned 60 seconds after its first-arriving fragment
       (:rfc:`1122#section-3.3.2`, :rfc:`8200#section-4.5`)
   * -
     - ``wireshark``
     - no buffer is abandoned by time, as ``fragment_add_check`` abandons none
       (:file:`reassemble.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT holds no buffer to abandon (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - no buffer is abandoned by time, as ``_defrag_ip_pkt`` and
       ``defragment6`` read no clock (:file:`scapy/layers/inet.py`,
       :file:`scapy/layers/inet6.py`)
   * - IPv4 and IPv6 reassembly, overlapping fragments,
       :attr:`IP.__discard_overlap__
       <pcapkit.foundation.reassembly.ip.reassembly.IP.__discard_overlap__>`
     - unset
     - an IPv4 fragment overwrites the octets it overlaps
       (:rfc:`791#section-3.2`); an IPv6 one, other than an exact duplicate,
       abandons its datagram as
       :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP`
       (:rfc:`8200#section-4.5`)
   * -
     - ``wireshark``
     - no datagram is abandoned, and an octet several fragments hold comes
       from the one with the lowest offset, the earliest of equal ones:
       ``fragment_add_work`` copies the fragments in order of offset, each only
       past the octets copied before it, flagging an overlap ``FD_OVERLAP`` or
       ``FD_OVERLAPCONFLICT`` (:file:`reassemble.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing: ``IP.unpack`` and
       ``IP6.unpack`` read each fragment on its own (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - an IPv4 datagram is abandoned as
       :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP` at its
       fragment with **MF** clear: ``_defrag_ip_pkt`` drops the buffer there, as
       ``_defrag_iter_and_check_offsets`` raises ``BadFragments`` on the overlap
       (:file:`scapy/layers/inet.py`). An IPv6 one as unset: ``defragment6``
       concatenates every fragment, overlaps included, but warns of each
       (:file:`scapy/layers/inet6.py`), a flag read as unset (:issue:`3316`)
   * - IPv4 and IPv6 reassembly, a fragment after which the datagram would end
       before octets received for it, :meth:`IP.reassembly
       <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
     - unset
     - an IPv6 datagram is abandoned as
       :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP`, its
       fragments not fitting (:rfc:`8200#section-4.5`); an IPv4 one takes its
       latest fragment with **MF** clear as its end (:rfc:`791#section-3.2`),
       and the octets past it are warned of
   * -
     - ``wireshark``
     - for IPv4 and IPv6, the first fragment with **MF** clear fixes the end,
       and the octets past it are warned of: ``fragment_add_work`` sets
       ``datalen`` once, flags a later such fragment ``FD_MULTIPLETAILS``, and
       copies nothing past ``datalen``, flagging it ``FD_TOOLONGFRAGMENT``
       (:file:`reassemble.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - none ends before octets received for it. At a fragment with **MF**
       clear, ``_defrag_ip_pkt`` joins every fragment of an IPv4 datagram, those
       past it included, if they run from offset zero with no gap or overlap,
       and drops the buffer otherwise (:file:`scapy/layers/inet.py`).
       ``defragment6`` never reads **M**, so an IPv6 datagram ends at the
       furthest octet received once a fragment with **M** clear has come,
       taking the fragments in order of offset (:file:`scapy/layers/inet6.py`).
       Scapy 2.7.0's ``defragment6`` keeps them in arrival order instead, its
       sort never moving one, which :mod:`pcapkit` does not follow, as that
       reads fragments arriving out of order as overlaps and holes
   * - IPv4 and IPv6 reassembly, a fragment with **MF** clear ending past an
       earlier one, :meth:`IP.reassembly
       <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
     - unset
     - it ends the datagram (:rfc:`791#section-3.2`), and the earlier one's
       partial last block is a hole again unless a fragment held it whole, so
       the datagram waits for the rest of that block, or times out
       (:rfc:`8200#section-4.5`)
   * -
     - ``wireshark``
     - the earlier one keeps the end, and the octets past it are warned of:
       ``fragment_add_work`` sets ``datalen`` once, flags the later one
       ``FD_MULTIPLETAILS``, and copies nothing past ``datalen``
       (:file:`reassemble.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - no IPv4 datagram meets a second such fragment: ``_defrag_ip_pkt``
       completes the buffer at the first, or drops it if its fragments leave a
       gap or an overlap (:file:`scapy/layers/inet.py`), so the second opens a
       buffer of its own. An IPv6 one as unset: ``defragment6`` fills the hole
       with ``X`` octets after a warning (:file:`scapy/layers/inet6.py`), a flag
       read as unset (:issue:`3316`)
   * - IPv4 and IPv6 reassembly, a fragment the capture cut short,
       :meth:`IP.reassembly
       <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
     - unset
     - the octets the capture holds are merged, and the rest of the length
       its header declares is a hole (:rfc:`791#section-3.2`,
       :rfc:`8200#section-4.5`). Where that length is taken from the octets
       captured instead, under an IPv4 Total Length of 0 and on IPv6, whose
       adapters derive it so, a final fragment cut short ends the datagram at
       the cut (:issue:`1555`, :issue:`1567`)
   * -
     - ``wireshark``
     - it stays out of reassembly: ``dissect_ip_v4`` and
       ``ipv6_reassemble_do`` call ``fragment_add_check`` only when
       ``tvb_bytes_exist`` holds for the length its header declares, the
       Payload Length's for IPv6 (:file:`dissectors/packet-ip.c`,
       :file:`dissectors/packet-ipv6.c`). Under an IPv4 Total Length of 0,
       ``dissect_ip_v4`` measures it against the frame's original length
       instead, which :mod:`pcapkit` does not follow, as that length is not
       part of the reassembly input
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - an IPv4 fragment is lined up by the length its header declares, and
       its octets joined, so those after a cut close over it: ``_defrag_ip_pkt``
       checks each offset against the lengths declared before it and joins the
       octets each fragment holds (:file:`scapy/layers/inet.py`). An IPv6 one
       as unset: ``defragment6`` fills the cut before the next fragment with
       ``X`` octets after a warning (:file:`scapy/layers/inet6.py`), a flag
       read as unset (:issue:`3316`)
   * - TLS and DTLS extensions, by handshake message,
       :mod:`pcapkit.protocols.application.ssl.schema`
     - unset
     - an extension decodes, and builds from keyword arguments, only in the
       messages its RFC, or the IANA registry's TLS 1.3 column, defines it in
       (:rfc:`9846#section-4.3`, :issue:`2853`)
   * -
     - ``wireshark``
     - an extension decodes and builds in the messages
       ``ssl_dissect_hnd_extension`` reads extensions in, as its ``case``
       there reads it (:file:`dissectors/packet-tls-utils.c`,
       :class:`~pcapkit.protocols.application.ssl.protocol.SSL`). Where the
       ``case`` reads nothing, a zero-length body decodes as empty, except for
       ``connection_id``, and any other body stays raw, since
       ``ssl_end_vector`` flags leftover octets. A DTLS ``Certificate``'s
       ``status_request`` reads nothing, as its ``case`` tests ``is_tls13``,
       which holds for a TLS 1.3 session alone.
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - in a TLS record, an extension decodes and builds in each message whose
       Scapy class reads an extension list, as the class
       ``_ExtensionsField.m2i`` picks reads it: by type alone, ``server_name``
       and ``status_request`` empty for no octets, as their ``MayEnd`` length
       reads them, ``status_request`` a request even in a ``Certificate``, and
       raw where ``_tls_ext_cls`` has no class, as for
       ``signed_certificate_timestamp``, ``compress_certificate`` and
       ``encrypted_client_hello`` (:file:`scapy/layers/tls/extensions.py`).
       ``key_share``, ``pre_shared_key``, ``supported_versions`` and
       ``early_data`` follow its ``msgtype`` tables
       (:file:`scapy/layers/tls/extensions.py`,
       :file:`scapy/layers/tls/keyexchange_tls13.py`), reading a
       ``HelloRetryRequest`` as the ``TLS13HelloRetryRequest`` Scapy dissects
       after a ``ClientHello`` offering TLS 1.3, whose ``msgtype`` is a
       ``ServerHello``'s (:file:`scapy/layers/tls/handshake.py`), and stay raw
       elsewhere. Where that lookup reads a ``random_bytes`` or ``msgtype`` the
       message or certificate entry lacks, as for ``key_share`` in an
       ``EncryptedExtensions``, Scapy keeps that as ``Raw``, which :mod:`pcapkit`
       does not follow, as the failure is the lookup's rather than the octets'.
       Where another type's structure is not empty, an empty body stays raw,
       though its Scapy class reads one with no field, as that reading holds no
       value of the structure. A DTLS record's as unset, as Scapy dissects no
       DTLS.
   * - TLS, :meth:`SSL._read_ext_connection_id
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_connection_id>`
     - unset
     - ``connection_id`` decodes in a DTLS ``ClientHello`` or ``ServerHello``
       alone (:rfc:`9146#section-10.2`)
   * -
     - ``wireshark``
     - it decodes in a TLS one too, as
       ``ssl_dissect_hnd_hello_ext_connection_id`` does
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``_ExtensionsField.m2i`` reads it as ``TLS_Ext_Unknown``,
       since ``_tls_ext_cls`` has no class for its type
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS, ``status_request`` of ``ocsp_multi``,
       :meth:`SSL._read_ext_status_request
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request>`
     - unset
     - its body stays raw, and a construction refuses it: ``status_request``
       defines ``ocsp`` alone (:rfc:`6066#section-8`), and value 2 is reserved
       (:rfc:`9846#section-11`)
   * -
     - ``wireshark``
     - it decodes and builds as an ``OCSPStatusRequest`` in a ``ClientHello``,
       as ``ssl_dissect_hnd_hello_ext_status_request`` reads it, and as an
       ``OCSPResponseList`` (:rfc:`6961#section-2.2`) in a TLS ``Certificate``,
       as ``tls_dissect_hnd_certificate_status`` reads it
       (:file:`dissectors/packet-tls-utils.c`). An empty ``ocsp_response_list``
       warns on a parse and is refused on a construction, as ``ssl_add_vector``
       reads on but flags it (:issue:`3316`); an empty ``OCSPResponse`` in it
       is as unset too, so read and built silently, as
       :rfc:`6961#section-2.2` allows it, though ``tls_dissect_ocsp_response``
       flags it
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``TLS_Ext_CSR`` reads its body as ``Raw``, since
       ``_StatusReqField.m2i`` has a class for ``ocsp`` alone
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS, ``status_request_v2``,
       :meth:`SSL._read_ext_status_request_v2
       <pcapkit.protocols.application.ssl.protocol.SSL._read_ext_status_request_v2>`
     - unset
     - its body stays raw, and a construction refuses it, as
       :rfc:`9846#section-4.5.1.1` deprecates it
   * -
     - ``wireshark``
     - it decodes and builds as a ``CertificateStatusRequestListV2`` in a
       ``ClientHello``, as ``ssl_dissect_hnd_hello_ext_status_request_v2`` reads
       it, each item as ``ssl_dissect_hnd_hello_ext_status_request`` reads it with
       ``has_length``: an ``OCSPStatusRequest`` for ``ocsp`` and ``ocsp_multi``
       whatever ``request_length`` says, and nothing for another type
       (:file:`dissectors/packet-tls-utils.c`). An empty list warns on a parse
       and is refused on a construction, as ``ssl_add_vector`` reads on but flags
       it with warning-level expert info, ``malformed_vector_length``
       (:issue:`3316`). A body whose items overrun the list, or with octets
       after it, stays raw, as ``ssl_add_vector`` and ``ssl_end_vector`` flag
       them
   * -
     - ``dpkt``
     - as unset: ``parse_extensions`` keeps every extension as its type and
       octets (:file:`dpkt/ssl.py`)
   * -
     - ``scapy``
     - as unset: ``_ExtensionsField.m2i`` reads it as ``TLS_Ext_Unknown``,
       since ``_tls_ext_cls`` has no class for its type
       (:file:`scapy/layers/tls/extensions.py`)
   * - TLS and DTLS records, :meth:`SSL._check_tls_record
       <pcapkit.protocols.application.ssl.protocol.SSL._check_tls_record>` and
       :meth:`SSL._read_tls_content
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_content>`
     - unset
     - a length past ``2 ** 14 + 2048`` (:rfc:`5246#section-6.2.3`), or past
       ``2 ** 14 + 256`` in a record read as TLS 1.3 or DTLS 1.3
       (:rfc:`9846#section-5.2`), a ``handshake``, ``alert`` or
       ``change_cipher_spec`` record of no octets (:rfc:`5246#section-6.2.1`),
       and a ``change_cipher_spec`` other than 1 (:rfc:`5246#section-7.1`) warn
       on a parse and are refused on a construction. A header sniffed for a
       record, by :meth:`TLS.record_header
       <pcapkit.protocols.application.tls.protocol.TLS.record_header>` or after
       another record, opens none past ``2 ** 14 + 2048``.
   * -
     - ``wireshark``
     - a length past ``2 ** 14 + 2048``, and an empty ``handshake``, ``alert``
       or ``change_cipher_spec`` record that octets follow, are as unset, as
       ``dissect_ssl3_record`` and ``dissect_dtls_record``
       (:file:`dissectors/packet-tls.c`, :file:`dissectors/packet-dtls.c`) call
       ``ssl_check_record_length``, which flags each with
       ``record_length_invalid`` (:issue:`3316`); such an empty record ending
       the octets read is refused, as both read the octet after its header. A
       record read as TLS 1.3 or DTLS 1.3 past ``2 ** 14 + 256``, but not
       ``2 ** 14 + 2048``, is read and built silently, as
       ``ssl_check_record_length`` bounds a TLS record by ``2 ** 14 + 256`` only
       once an earlier hello has made the session TLS 1.3, and a DTLS one never.
       It bounds such a session's later records so too, which :mod:`pcapkit`
       does not follow, as it reads each record on its own.
       ``ssl_dissect_change_cipher_spec`` reads any value silently
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS record's is read and built, as ``TLSRecord.unpack`` checks none
       (:file:`dpkt/ssl.py`); a DTLS record's as unset, as DPKT dissects no DTLS
   * -
     - ``scapy``
     - a TLS record's is read and built, as ``TLS`` reads any length and
       ``TLSChangeCipherSpec`` any value (:file:`scapy/layers/tls/record.py`);
       a DTLS record's as unset, as Scapy dissects no DTLS
   * - DTLS unified-header and ``tls12_cid`` records, :meth:`DTLS.read
       <pcapkit.protocols.application.dtls.protocol.DTLS.read>`
     - unset
     - a unified header's ciphertext under 16 octets
       (:rfc:`9147#section-4.2.3`) or over ``2 ** 14 + 256``
       (:rfc:`9147#section-4`), or a ``tls12_cid`` record past
       ``2 ** 14 + 2048`` (:rfc:`9146#section-4`), warns on a parse and is
       refused on a construction; a header after another record opens none
       past them
   * -
     - ``wireshark``
     - a unified header's is read and built silently, as
       ``dissect_dtls13_record`` reads its ciphertext of any length,
       ``dtls13_setup_keys`` declining to decrypt a short one; a ``tls12_cid``
       record's is as unset, as ``dissect_dtls_record`` flags it through
       ``ssl_check_record_length`` (:file:`dissectors/packet-dtls.c`,
       :issue:`3316`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DTLS dissector: ``UDP`` keeps a datagram's
       payload as octets (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DTLS layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)
   * - TLS and DTLS hellos, :meth:`SSL._read_tls_client_hello
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_client_hello>`
       and :meth:`SSL._read_tls_server_hello
       <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_server_hello>`
     - unset
     - a ``legacy_session_id`` over 32 octets, an empty or odd
       ``cipher_suites``, empty ``legacy_compression_methods``
       (:rfc:`9846#section-4.2.2`), and the ``extensions`` of a ``ClientHello``
       offering TLS 1.3 or DTLS 1.3 under 7 or 8 octets
       (:rfc:`9147#section-5.3`) warn on a parse and are refused on a
       construction; an odd ``cipher_suites`` is kept as its octets
   * -
     - ``wireshark``
     - an empty or odd ``cipher_suites`` and empty
       ``legacy_compression_methods`` are as unset, as
       ``ssl_dissect_hnd_cli_hello`` reads each vector through
       ``ssl_add_vector``, which flags one under its bound, and the whole suites
       of an odd one, ``ssl_end_vector`` flagging the octet left
       (:issue:`3316`). The others are read and built silently, as
       ``ssl_dissect_hnd_hello_common`` reads a session ID of any length and
       ``ssl_dissect_hnd_extension`` bounds no list
       (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS hello's is read and built, as ``TLSClientHello.unpack`` and
       ``TLSServerHello.unpack`` check none, but an odd ``cipher_suites`` is
       refused, as its ``struct.unpack`` raises (:file:`dpkt/ssl.py`); a DTLS
       hello's as unset
   * -
     - ``scapy``
     - a TLS hello's is read and built, as ``TLSClientHello`` and
       ``TLSServerHello`` check none (:file:`scapy/layers/tls/handshake.py`),
       but an odd ``cipher_suites`` is refused, as ``_TLSMsgListField.m2i``
       keeps a hello that fails to dissect as ``Raw``
       (:file:`scapy/layers/tls/record.py`); a DTLS hello's as unset
   * - TLS and DTLS extensions, their content, :meth:`SSL._check_extension
       <pcapkit.protocols.application.ssl.protocol.SSL._check_extension>`
     - unset
     - a vector under its RFC's bound, as an empty ``supported_groups`` list,
       ``HostName``, ``ProtocolName`` or ``key_exchange``, a
       ``server_name_list`` naming two host names (:rfc:`6066#section-3`),
       padding other than zeros (:rfc:`7685#section-3`), a
       ``record_size_limit`` below 64 (:rfc:`8449#section-4`), a
       ``ClientHello``'s ``supported_versions`` of an odd number of octets
       (:rfc:`9846#section-4.3.1`), and an ``encrypted_client_hello`` config's
       ``cipher_suites`` under 4 octets or of no whole number of 4-octet suites
       (:rfc:`9849#section-4`), the last two kept as the extension's octets
       where their items do not tile, warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - a vector under its RFC's bound is as unset where the dissector
       ``ssl_dissect_hnd_extension`` calls for its type reads it through
       ``ssl_add_vector``, which flags it, and so are an odd
       ``supported_versions`` and ``cipher_suites`` of no whole number of
       suites, whose octets left ``ssl_end_vector`` flags (:issue:`3316`). But
       an empty first ``ProtocolName`` ending a ``ClientHello`` is refused, as
       ``ssl_dissect_hnd_hello_ext_alpn`` reads its first octet for the JA4
       fingerprint, past the hello. The others are read and built silently: an
       empty ``ec_point_format_list``, ``HpkePublicKey``, ``public_name`` or
       ``encrypted_client_hello`` payload, each of which
       ``ssl_dissect_hnd_hello_ext_ec_point_formats`` or
       ``ssl_dissect_hnd_hello_ext_ech`` reads by its length alone; an empty
       ``ResponderID``, as ``ssl_dissect_hnd_hello_ext_status_request`` leaves
       the ``responder_id_list`` undecoded, noting a non-empty one with
       ``hs_ext_cert_status_undecoded`` whatever it holds; and two host names,
       padding other than zeros and a ``record_size_limit`` below 64, which
       their dissectors check none of. ``tls_dissect_sct`` reads the fields of
       an empty ``SerializedSCT`` from the octets after it, refusing where they
       run out, which :mod:`pcapkit` does not follow, as those octets are not
       the SCT's (:file:`dissectors/packet-tls-utils.c`)
   * -
     - ``dpkt``
     - a TLS extension's is read and built, as ``parse_extensions`` keeps each
       ``extension_data`` raw (:file:`dpkt/ssl.py`); a DTLS one's as unset
   * -
     - ``scapy``
     - a TLS extension's is read and built, as its class checks none
       (:file:`scapy/layers/tls/extensions.py`), but an odd
       ``supported_versions`` and an empty ``key_exchange`` of a curve
       ``_tls_named_curves`` lists are refused, as ``_TLSMsgListField.m2i`` keeps
       a hello that ``TLS_Ext_SupportedVersion_CH`` or
       ``KeyShareEntry.post_dissection`` fails as ``Raw``
       (:file:`scapy/layers/tls/record.py`,
       :file:`scapy/layers/tls/keyexchange_tls13.py`,
       :file:`scapy/layers/tls/crypto/groups.py`); a DTLS one's as unset
   * - POP3, :class:`~pcapkit.protocols.application.pop3.protocol.POP3`
     - unset
     - a status line of more than 512 octets or a command line of more than
       255 (:rfc:`2449#section-4`), text or a parameter not in its encoding
       (:rfc:`1939#section-3`, :rfc:`6856#section-2`), and a challenge that is
       not Base64 (:rfc:`5034#section-4`) warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_pop`` checks none of
       them (:file:`dissectors/packet-pop.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no POP3 dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no POP3 layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)
   * - ESP, :meth:`SecurityAssociation.extend
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.extend>`
     - unset
     - under Extended Sequence Numbers, a packet's high-order 32 bits are
       inferred from the highest sequence number the SA has authenticated
       (:rfc:`4303#appendix-A.2.2`)
   * -
     - ``wireshark``
     - they are the SA's ``seqh``, moved by at most one subspace against the
       first packet under the same SPI to authenticate, with a window of
       ``0x8000``, as ``dissect_esp`` moves an SA's "ESN High Bits"
       (:file:`dissectors/packet-ipsec.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT keeps no SA: ``ESP`` holds the SPI and the
       Sequence Number alone (:file:`dpkt/esp.py`)
   * -
     - ``scapy``
     - they are the SA's ``seqh`` as is, and :meth:`ESP.make
       <pcapkit.protocols.internet.esp.protocol.ESP.make>` takes them for an
       ``esn`` left out, as ``SecurityAssociation._decrypt_esp`` and
       ``_encrypt_esp`` take the SA's ``esn`` (:file:`scapy/layers/ipsec.py`)
   * - Mobility Header, :meth:`MH._read_closed
       <pcapkit.protocols.internet.mh.protocol.MH._read_closed>`
     - unset
     - a status or code its RFC leaves unassigned, of an FBack or LRA message
       (:rfc:`5568#section-6.2.3`, :rfc:`6705#section-10.2`) or of an IPv6
       Address/Prefix or LMA Address option (:rfc:`5568#section-6.4.2`,
       :rfc:`5949#section-6.2.2`), is read on and warned of, and a construction
       refuses it
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_fmip6_fback``,
       ``dissect_pmip6_lra``, ``dissect_pmip6_opt_mhipv6ap`` and
       ``dissect_pmip6_opt_lmaa`` read it (:file:`dissectors/packet-mip6.c`)
   * -
     - ``dpkt``
     - as unset
   * -
     - ``scapy``
     - as unset
   * - Mobility Header, option values other than the codes above, through
       :meth:`MH._report_rule
       <pcapkit.protocols.internet.mh.protocol.MH._report_rule>`
     - unset
     - a CGA Parameters Collision Count other than ``0``, ``1`` or ``2``
       (:rfc:`3972#section-3`), an MH-LLA Option-Code other than ``2``
       (:rfc:`5568#section-6.4.4`), an IPv4 Home Address prefix length of ``0``
       (:rfc:`5555#section-3.1.1`), an IPv6 Address/Prefix one past ``128``
       (:rfc:`5568#section-6.4.2`), a Redirect whose ``K`` and ``N`` flags
       agree (:rfc:`6463#section-4.2`) and a MAG Multipath Binding with ``B``
       and ``O`` both set (:rfc:`8278#section-4.1`) are read on and warned of,
       and a construction refuses them. An IPv4 Home Address prefix length past
       ``32``, and an Anchored Prefix, Local Prefix or Previous MAAR one past
       ``128`` (:rfc:`8885#section-4.3`, :rfc:`8885#section-4.4`,
       :rfc:`8885#section-4.5`), which their RFCs are silent on, warn on a parse
       and on a construction alike
   * -
     - ``wireshark``
     - the CGA Parameters, MH-LLA, IPv4 Home Address, IPv6 Address/Prefix and
       Redirect values are read silently and built, as
       ``dissect_mip6_opt_cgar`` reads the parameters as octets and
       ``dissect_fmip6_opt_lla``, ``dissect_pmip6_opt_ipv4ha``,
       ``dissect_pmip6_opt_mhipv6ap`` and ``dissect_pmip6_opt_redir`` check
       none of them (:file:`dissectors/packet-mip6.c`). The others are as
       unset, since ``proto_reg_handoff_mip6`` registers no ``mip6.option``
       dissector for their types, which ``dissect_mipv6_options`` marks as not
       dissected
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Mobility Header: ``IP6.unpack`` reads the
       extension headers ``EXT_HDRS`` lists, which leave it out
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - the CGA Parameters and MH-LLA values are read silently and built, as
       ``MIP6OptCGAParams`` reads the parameters as octets and
       ``MIP6OptLLAddr`` any ``ocode``. The others are as unset, since
       ``moboptcls`` has no class for their types, which ``MIP6OptUnknown``
       keeps as octets (:file:`scapy/layers/inet6.py`)
   * - HOPOPT and IPv6-Opts, the SMF TaggerID of
       :meth:`HOPOPT._read_opt_smf_dpd
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._read_opt_smf_dpd>`
       and :meth:`IPv6_Opts._read_opt_smf_dpd
       <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_smf_dpd>`
     - unset
     - a ``NULL``, ``IPv4`` or ``IPv6`` TaggerID whose ``TidLen`` is not ``0``,
       ``3`` or ``15`` (:rfc:`6621#section-6.1.1`) is read as ``TidLen + 1``
       octets, none for ``NULL``, and warned of, and a construction refuses it
   * -
     - ``wireshark``
     - it is read so silently and built, as ``dissect_opt_smf_dpd`` reads
       ``TidLen + 1`` octets for any type but ``NULL``
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset
   * -
     - ``scapy``
     - as unset
   * - ESP, an implicit IV, :meth:`SecurityAssociation.decrypt
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.decrypt>`
       and :meth:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation.encrypt`
     - unset
     - under Extended Sequence Numbers, it is the full 64-bit sequence number
       (:rfc:`8750#section-4`)
   * -
     - ``wireshark``
     - for ``ENCR_AES_GCM_16_IIV`` and ``ENCR_CHACHA20_POLY1305_IIV``, it is the
       low-order 32 bits, zero-extended, as ``dissect_esp`` builds their nonce
       (:file:`dissectors/packet-ipsec.c`); ``ENCR_AES_CCM_8_IIV`` is as unset,
       since Wireshark has no AES-CCM transform
   * -
     - ``dpkt``
     - as unset
   * -
     - ``scapy``
     - as unset
   * - IPv4, an option pointer, :meth:`IPv4._read_opt_rr
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rr>` and the LSR,
       SSR and TS readers
     - unset
     - a Record Route, Loose or Strict Source Route pointer below 4, or a
       Timestamp pointer below 5, is warned of on read and on a rebuild, and
       refused on a fresh build (:rfc:`791#section-3.1`)
   * -
     - ``wireshark``
     - a route pointer is as unset, as ``dissect_ipopt_record_route`` and
       ``dissect_ipopt_route`` flag it ``ei_ip_opt_ptr_before_address`` and skip
       the route's addresses (:issue:`3316`); a Timestamp pointer is read and
       built silently, as ``dissect_ipopt_timestamp`` only labels it, with no
       expert info. ``dissect_ip_options`` goes on to the next option either way
       (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built, as ``IP.unpack`` keeps the options as raw octets
       (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is read and built, as the pointer of ``IPOption_RR``, which
       ``IPOption_LSRR`` and ``IPOption_SSRR`` extend, and of
       ``IPOption_Timestamp`` is a plain ``ByteField`` (:file:`scapy/layers/inet.py`)
   * - IPv4, an option pointer off its boundary, :meth:`IPv4._read_opt_rr
       <pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rr>` and the LSR,
       SSR and TS readers
     - unset
     - a Record Route, Loose or Strict Source Route pointer that misses an
       address boundary, or a Timestamp pointer that misses an entry boundary
       -- a 32-bit slot's, or an address and timestamp pair's under flags 1 and
       3 -- is read on and warned of, on a construction too, since
       :rfc:`791#section-3.1` is silent on it
   * -
     - ``wireshark``
     - a route pointer is warned of as unset, which
       ``dissect_ipopt_record_route`` and ``dissect_ipopt_route`` flag
       ``ei_ip_opt_ptr_middle_address``; a Timestamp pointer is read and built
       silently, as ``dissect_ipopt_timestamp`` only labels the pointer, with
       no expert info (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP.unpack`` keeps the options as
       raw octets (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is read and built silently, as the pointer of ``IPOption_RR``, which
       ``IPOption_LSRR`` and ``IPOption_SSRR`` extend, and of
       ``IPOption_Timestamp`` is a plain ``ByteField`` (:file:`scapy/layers/inet.py`)
   * - ICMPv6, :meth:`ICMPv6._read_opt_dnssl
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl>`
     - unset
     - a DNS Search List name holding a compression pointer ends the list, the
       field kept from its first octet as padding; it is warned of on a parse
       and refused on construction (:rfc:`8106#section-5.2`)
   * -
     - ``wireshark``
     - it is read silently as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`, and
       built, and the list goes on. A name whose own labels hold a ``0x41``
       bitstring label or run past the option, which unset refuses
       (:rfc:`8106#section-5.2`, :rfc:`1035#section-3.1`), is read silently as
       a :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its octets
       in the option, and built; one running past ends the list, as the loop of
       ``dissect_icmpv6_nd_opt`` ends past the option's end, and the options
       after it are read as well. ``get_dns_name`` reads a name from its own
       first octet into the rest of the ICMPv6 message, counts its pointers
       from that octet, an offset no RFC defines, and refuses as malformed a
       read past the message, or a name longer than a pointer alone whose text
       holds no plain label. The name is :obj:`None` where ``expand_dns_name``
       takes the pointers as looping or the name as too long for
       ``MAX_DNAME_LEN``, and the root where it is the pointer alone and leads
       to the root label or to a label opening with a zero octet, as
       ``get_dns_name`` keys ``<Root>`` on that octet. A bitstring label is
       named ``\[x<hex>/<count>]`` as ``expand_dns_name`` writes it
       (:rfc:`2673#section-3.2`), not as Wireshark shows the name, which
       ``format_text`` cuts at ``name_len``, a count leaving bitstring labels
       out: ``a\[xab/8]`` shows as ``a``, naming fewer octets than were read.
       Another extended label is refused, as Wireshark knows no length for it:
       at a target, it reads the next name from the octet after that label's
       first, an offset no list of names rebuilds; in the name itself, it names
       the name ``<Unknown extended label>`` and reads the next one from inside
       that label (:file:`dissectors/packet-icmpv6.c`,
       :file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it ends the list silently, and is built. ``DomainNameListField.m2i``
       reads it on, the pointer's first octet as a label length
       (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a DNS Search List name over 255 octets, :meth:`ICMPv6._read_opt_dnssl
       <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl>`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8106#section-5.2`, :rfc:`1035#section-2.3.4`)
   * -
     - ``wireshark``
     - it is read silently as a
       :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its octets
       whose name is :obj:`None`, as a name ending at a pointer has when too
       long, and built, and the list goes on. ``expand_dns_name`` stops
       writing a name's text once it fills ``MAX_DNAME_LEN`` and names it
       ``<Name too long>``, with no expert info: for plain labels, a name over
       255 octets (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DomainNameListField.m2i`` and
       ``i2m`` check no length (:file:`scapy/layers/inet6.py`)
   * - PCAP-NG, a repeated once-only option, :meth:`PCAPNG._check_option_once
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._check_option_once>`
     - unset
     - it is warned of and kept, and refused on a fresh construction
       (draft-ietf-opsawg-pcapng-06 section 3.5)
   * -
     - ``wireshark``
     - it is read silently, as ``pcapng_process_uint32_option`` and its
       siblings ignore the failure to add it again (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - it is read silently, as ``_PcapngBlock._do_unpack_options`` appends
       every option (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - it is read silently, as ``RawPcapNgReader._read_options`` keeps the
       last (:file:`scapy/utils.py`)
   * - PCAP-NG, a Block Total Length off a multiple of 4,
       :meth:`PCAPNG.read <pcapkit.protocols.misc.pcapng.protocol.PCAPNG.read>`
     - unset
     - it is warned of, the block read as long as it says, and refused on a
       fresh construction (draft-ietf-opsawg-pcapng-06 section 3.1)
   * -
     - ``wireshark``
     - it is read silently, rounded up to a multiple of 4, as
       ``pcapng_read_block`` rounds it with ``WS_ROUNDUP_4``
       (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - it is read silently as long as it says, as ``Reader.__iter__`` reads
       the block (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - it is warned of, the block read past its padding to the next multiple
       of 4, as ``RawPcapNgReader._read_block_tail`` skips it, and refused on
       a fresh construction (:file:`scapy/utils.py`)
   * - PCAP-NG, alignment padding that is not all zeros,
       :meth:`PCAPNG._read_padding
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._read_padding>`
     - unset
     - it is warned of and kept, and refused on a fresh construction
       (draft-ietf-opsawg-pcapng-06 section 3.6.2)
   * -
     - ``wireshark``
     - it is read silently, as ``pcapng_process_options`` and
       ``pcapng_read_packet_block`` step over it (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - it is read silently, as ``EnhancedPacketBlock.unpack`` and
       ``PcapngOption.__len__`` step over it (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - it is read silently, as ``RawPcapNgReader._read_options`` and
       ``_read_block_epb`` step over it (:file:`scapy/utils.py`)
   * - PCAP-NG, reserved ``epb_flags`` or ``pack_flags`` bits 12 to 15 set,
       :meth:`PCAPNG._check_flags_reserved
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._check_flags_reserved>`
     - unset
     - they are warned of and kept, and refused on a fresh construction
       (draft-ietf-opsawg-pcapng-06 section 4.3.1)
   * -
     - ``wireshark``
     - they are read silently, as ``pcapng_process_packet_block_option``
       keeps the word whole (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - they are read silently, as ``PcapngOption.unpack`` decodes no
       flags word (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - they are read silently, as ``RawPcapNgReader._read_block_epb`` reads
       the direction bits alone (:file:`scapy/utils.py`)
   * - PCAP-NG, NRB name resolution data holding no name or not ending in a
       zero terminator, :meth:`PCAPNG._check_record_names
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._check_record_names>`
     - unset
     - either is warned of and read on, and refused on a fresh construction
       (draft-ietf-opsawg-pcapng-06 section 4.5)
   * -
     - ``wireshark``
     - data holding no name is read silently, as
       ``pcapng_read_name_resolution_block`` reads it; an unterminated name is
       refused, as ``name_resolution_block_find_name_end`` returns
       ``WTAP_ERR_BAD_FILE`` (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - as unset, as ``Reader.__iter__`` reads no NRB (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - as unset, as ``RawPcapNgReader`` reads no NRB (:file:`scapy/utils.py`)
   * - PCAP-NG, a Section Header Block's Major Version other than 1,
       :meth:`PCAPNG._check_major_version
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._check_major_version>`
     - unset
     - it is refused on a parse and on a construction, as it names a layout of
       the section that is not known (draft-ietf-opsawg-pcapng-06 section 4.1)
   * -
     - ``wireshark``
     - it is refused, as ``pcapng_read_section_header_block`` returns
       ``WTAP_ERR_UNSUPPORTED`` (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - it is refused, as ``Reader.__init__`` raises :exc:`ValueError` for the
       first section's; ``Reader.__iter__`` skips a later section's header and
       reads on in the first section's byte order, which :mod:`pcapkit` does not
       follow, as it would read that section as wrong data
       (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - it is refused. In the first section ``RawPcapNgReader._read_block_shb``
       warns and raises :exc:`EOFError`, which ``RawPcapNgReader.__init__``
       turns into ``Scapy_Exception``; in a later one it only warns, the
       :exc:`EOFError` ending the read as the end of the file, which
       :mod:`pcapkit` does not follow, as it would end the read early with only
       a warning (:file:`scapy/utils.py`)
   * - PCAP-NG, a Section Header Block's Minor Version other than 0,
       :meth:`PCAPNG._check_minor_version
       <pcapkit.protocols.misc.pcapng.protocol.PCAPNG._check_minor_version>`
     - unset
     - 2 is read silently, as a reader treats it as 0, and another is warned of
       and read on; a fresh construction refuses either, as a writer writes 0
       alone (draft-ietf-opsawg-pcapng-06 section 4.1)
   * -
     - ``wireshark``
     - 2 is read silently and built; another is refused, as
       ``pcapng_read_section_header_block`` returns ``WTAP_ERR_UNSUPPORTED``
       for a version other than 1.0 and 1.2 (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``Reader.__init__`` checks the Major
       Version alone and ``Reader.__iter__`` skips a later section's header
       (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``RawPcapNgReader._read_block_shb``
       skips the field (:file:`scapy/utils.py`)
   * - HTTP/2, a frame's stream, :meth:`HTTPv2.read
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2.read>`
     - unset
     - a ``SETTINGS``, ``PING`` or ``GOAWAY`` frame on a stream other than 0, a
       ``DATA``, ``HEADERS``, ``PRIORITY``, ``RST_STREAM``, ``PUSH_PROMISE`` or
       ``CONTINUATION`` frame on stream 0 (:rfc:`9113#section-6`), a
       ``PUSH_PROMISE`` frame promising stream 0 or an odd one
       (:rfc:`9113#section-5.1.1`), or a stream depending on itself
       (:rfc:`7540#section-5.3.1`) is read on and warned of, and a
       construction refuses it
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_http2_pdu`` and the frame
       dissectors read it (:file:`dissectors/packet-http2.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``Frame.unpack`` and the frame classes
       read it (:file:`dpkt/http2.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``H2Frame`` and the frame classes read
       it (:file:`scapy/contrib/http2.py`)
   * - HTTP/2, a ``SETTINGS`` or ``WINDOW_UPDATE`` value, :meth:`HTTPv2._read_http_settings
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2._read_http_settings>` and
       :meth:`HTTPv2._read_http_window_update
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2._read_http_window_update>`
     - unset
     - an ``ACK`` carrying settings (:rfc:`9113#section-6.5`), a
       ``SETTINGS_ENABLE_PUSH`` other than 0 or 1, a
       ``SETTINGS_INITIAL_WINDOW_SIZE`` past 2\ :sup:`31` - 1, a
       ``SETTINGS_MAX_FRAME_SIZE`` outside 2\ :sup:`14` to 2\ :sup:`24` - 1
       (:rfc:`9113#section-6.5.2`), or an increment of 0
       (:rfc:`9113#section-6.9`) is read on and warned of, and a construction
       refuses it
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_http2_settings`` and
       ``dissect_http2_window_update`` read it (:file:`dissectors/packet-http2.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``SettingsFrame.unpack`` and
       ``WindowUpdateFrame.unpack`` read it (:file:`dpkt/http2.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``H2SettingsFrame`` and
       ``H2WindowUpdateFrame`` read it (:file:`scapy/contrib/http2.py`)
   * - HTTP/2, a frame's Length, :meth:`HTTPv2._check_size
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2._check_size>` and
       :meth:`HTTPv2._read_http_settings
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2._read_http_settings>`
     - unset
     - a ``PRIORITY``, ``RST_STREAM``, ``PING`` or ``WINDOW_UPDATE`` frame whose
       Length is not 5, 4, 8 or 4, or a ``SETTINGS`` frame whose Length is no
       multiple of 6 (:rfc:`9113#section-6.3` to :rfc:`9113#section-6.9`), is
       read at its fields, a surplus kept as ``__remainder__`` and a shortfall
       read short, and warned of; a construction refuses it
   * -
     - ``wireshark``
     - a longer ``PRIORITY``, ``RST_STREAM``, ``PING`` or ``WINDOW_UPDATE``
       frame is read silently and built, as its dissector leaves the surplus
       unread; any other is refused, as ``proto_tree_add_item`` runs past the
       frame (:file:`dissectors/packet-http2.c`)
   * -
     - ``dpkt``
     - it is refused, as the frame class's ``unpack`` raises
       (:file:`dpkt/http2.py`)
   * -
     - ``scapy``
     - a longer ``PRIORITY`` or ``RST_STREAM`` frame is read silently and built,
       the surplus a ``Raw`` payload of ``H2PriorityFrame`` or
       ``H2ResetFrame``; any other is refused, as ``H2SettingsFrame``,
       ``H2PingFrame`` and ``H2WindowUpdateFrame`` assert their length and a
       shorter frame's fields run past it (:file:`scapy/contrib/http2.py`)
   * - HTTP/2, a frame's padding, :meth:`HTTPv2._check_padding
       <pcapkit.protocols.application.httpv2.protocol.HTTPv2._check_padding>`
     - unset
     - a ``DATA``, ``HEADERS`` or ``PUSH_PROMISE`` frame whose Pad Length runs
       past the octets after its fields (:rfc:`9113#section-6.1`,
       :rfc:`9113#section-6.2`, :rfc:`9113#section-6.6`) has those octets read
       as padding, and is warned of; a construction refuses it
   * -
     - ``wireshark``
     - it is refused, as ``dissect_http2_headers`` and
       ``dissect_http2_push_promise`` throw ``ReportedBoundsError`` and
       ``dissect_http2_data`` adds padding past the frame
       (:file:`dissectors/packet-http2.c`)
   * -
     - ``dpkt``
     - it is refused, as ``PaddedFrame.unpack`` raises (:file:`dpkt/http2.py`)
   * -
     - ``scapy``
     - it is refused, as ``H2PaddedDataFrame.get_data_len`` and the padded
       frames' ``get_hdrs_len`` assert (:file:`scapy/contrib/http2.py`)
   * - HTTP/1, a line that is no field line, :meth:`HTTPv1._check_field_line
       <pcapkit.protocols.application.httpv1.protocol.HTTPv1._check_field_line>`
     - unset
     - a whitespace-led line after the start line (:rfc:`9112#section-2.2`), or
       a line with no colon (:rfc:`9112#section-5`), is left out of the header
       fields, kept in ``raw_header`` and warned of; a construction refuses it
   * -
     - ``wireshark``
     - as unset for a whitespace-led line with a colon, whose name
       ``process_header`` reports as ``ei_http_bad_header_name``; any other is
       read silently and built, as ``dissect_http_message`` ends the field
       section there (:file:`dissectors/packet-http.c`)
   * -
     - ``dpkt``
     - it is refused where ``parse_headers``, which reads it to each LF and
       strips each part, finds a part with other than one word before its first
       colon ahead of any empty part, at which it ends the field section;
       otherwise it is read silently and built (:file:`dpkt/http.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``_parse_headers`` reads a
       whitespace-led line as a field and skips one with no colon
       (:file:`scapy/layers/http.py`)
   * - HTTP/1, a field name or value, :meth:`HTTPv1._check_field_line
       <pcapkit.protocols.application.httpv1.protocol.HTTPv1._check_field_line>`
     - unset
     - a field name that is no token, as with whitespace before the colon
       (:rfc:`9110#section-5.1`, :rfc:`9112#section-5.1`), or a CR, LF or NUL
       in a field value (:rfc:`9110#section-5.5`), is read on and warned of,
       and a construction refuses it
   * -
     - ``wireshark``
     - as unset, as ``process_header`` reports a name as
       ``ei_http_bad_header_name`` and ``detect_trailing_stray_characters`` a NUL
       as ``ei_string_trailing_characters``, but for a name ``is_token_char``
       takes, as one with a ``\``, and for a CR or LF before any NUL in a value,
       at which ``tvb_find_line_end`` ends the line: these are read silently and
       built (:file:`dissectors/packet-http.c`, :file:`proto.c`, :file:`tvbuff.c`)
   * -
     - ``dpkt``
     - as for a line that is no field line, above
   * -
     - ``scapy``
     - it is read silently and built, as ``_parse_headers`` reads it
       (:file:`scapy/layers/http.py`)
   * - HTTP/1, a status code, :meth:`HTTPv1._read_http_header
       <pcapkit.protocols.application.httpv1.protocol.HTTPv1._read_http_header>`
     - unset
     - one outside 100 to 599 (:rfc:`9110#section-15`) is read on and warned
       of, and a construction refuses it
   * -
     - ``wireshark``
     - it is read silently and built, as ``basic_response_dissector`` reads any
       three digits (:file:`dissectors/packet-http.c`)
   * -
     - ``dpkt``
     - it is read silently and built, as ``Response.unpack`` reads any digits
       (:file:`dpkt/http.py`)
   * -
     - ``scapy``
     - it is read silently and built, as ``HTTPResponse.do_dissect`` reads it
       (:file:`scapy/layers/http.py`)
   * - ESP, the ``ENCR_AES_GCM_16_IIV`` tag, :meth:`SecurityAssociation.decrypt
       <pcapkit.protocols.internet.esp.protocol.SecurityAssociation.decrypt>`
     - unset
     - it is verified, over the SPI and the sequence number as associated data
       (:rfc:`8750#section-4`, :rfc:`4106#section-5`)
   * -
     - ``wireshark``
     - the payload decrypts with no associated data and its tag unchecked, so
       the packet authenticates nothing, as ``dissect_esp`` leaves this
       suite's ``icv_type`` unchecked under ``NULL`` authentication
       (:file:`dissectors/packet-ipsec.c`); a construction still writes the
       tag
   * -
     - ``dpkt``
     - as unset, since DPKT keeps no SA: ``ESP`` holds the SPI and the
       Sequence Number alone (:file:`dpkt/esp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no implicit IV transform: each AEAD entry of
       ``CRYPT_ALGOS`` reads an explicit IV (:file:`scapy/layers/ipsec.py`)
   * - IPv6, a jumbogram, :meth:`IPv6.read
       <pcapkit.protocols.internet.ipv6.protocol.IPv6.read>`
     - unset
     - each error :rfc:`2675#section-3` has a receiver detect -- a Payload
       Length of 0 beside a Hop-by-Hop Options header and no Jumbo Payload
       option, the option beside a non-zero Payload Length or a Fragment
       header, and a Jumbo Payload Length below 65,536 -- warns on a parse and
       is refused on a construction
   * -
     - ``wireshark``
     - as unset, as ``dissect_ipv6`` and ``dissect_opt_jumbo`` flag each with
       expert info; but ``dissect_fraghdr`` flags a Fragment header only beside
       a jumbogram it sizes, so beside another error one is read silently
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - each is read and built silently, as ``IP6.unpack`` checks none of them
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - each is read and built silently, as ``IPv6.extract_padding`` checks
       none of them (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Type 2 header, :meth:`IPv6_Route._read_data_type_2
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_2>`
     - unset
     - a ``Hdr Ext Len`` other than ``2`` (:rfc:`6275#section-6.4.1`) warns on
       a parse and is refused on a construction, and the header is read by it
   * -
     - ``wireshark``
     - one above ``2`` is as unset, and one below refused, as
       ``dissect_routing6_mipv6`` flags it with expert info and reads the home
       address past a shorter header (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader.unpack`` checks no
       ``Hdr Ext Len`` (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - an odd one is refused, and an even one read and built silently, as
       ``IPv6ExtHdrRouting`` reads ``8 * Hdr Ext Len`` octets as whole
       addresses (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, a Type 2 header's ``Segments Left``,
       :meth:`IPv6_Route._read_data_type_2
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_2>`
     - unset
     - one other than ``1`` (:rfc:`6275#section-6.4.1`) warns on a parse and is
       refused on a construction
   * -
     - ``wireshark``
     - as unset, as ``dissect_routing6_mipv6`` reads on but flags it with
       warning-level expert info, ``ei_ipv6_routing_invalid_segleft``, so it is
       warned of on a parse and refused on a construction
       (:file:`dissectors/packet-ipv6.c`, :issue:`3316`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6RoutingHeader`` reads
       ``segs_left`` as a plain octet and checks it nowhere (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``IPv6ExtHdrRouting`` reads
       ``segleft`` as a plain ``ByteField`` and checks it nowhere
       (:file:`scapy/layers/inet6.py`)
   * - IPv6-Route, an RPL header, :meth:`IPv6_Route._read_data_type_rpl
       <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_rpl>`
     - unset
     - a ``Hdr Ext Len``, ``Pad``, ``CmprI`` and ``CmprE`` giving no whole
       number of addresses, at least one (:rfc:`6554#section-4.2`), warn on a
       parse and on a construction, as the RFC refuses none; a ``Pad`` other
       than ``0`` where ``CmprI`` and ``CmprE`` are both ``0``
       (:rfc:`6554#section-3`) warns on a parse and is refused on a
       construction
   * -
     - ``wireshark``
     - they are read and built silently, as ``dissect_routing6_rpl`` truncates
       the count, and reads no address under a ``Hdr Ext Len`` of ``0``;
       otherwise a count the truncation leaves below ``0`` is as unset, and one
       of ``1`` whose ``Addresses[n]`` overruns the header is refused. Such a
       ``Pad`` is as unset, as ``dissect_routing6_rpl`` flags it
       ``ei_ipv6_routing_rpl_cmpri_cmpre_pad`` (:file:`dissectors/packet-ipv6.c`,
       :issue:`3316`)
   * -
     - ``dpkt``
     - they are read and built silently, as ``IP6RoutingHeader.unpack`` checks
       no ``Hdr Ext Len`` and reads the ``CmprI``, ``CmprE`` and ``Pad`` word
       as reserved bits (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as for a Type 2 header's ``Hdr Ext Len``
   * - DCCP, an option's Length, :meth:`DCCP._check_option_length
       <pcapkit.protocols.transport.dccp.protocol.DCCP._check_option_length>`
     - unset
     - an NDP Count Length outside ``3`` to ``8`` (:rfc:`4340#section-7.7`), a
       Timestamp or Data Checksum Length other than ``6``
       (:rfc:`4340#section-13.1`, :rfc:`4340#section-9.3`), a Timestamp Echo
       Length other than ``6``, ``8`` or ``10`` (:rfc:`4340#section-13.3`), an
       Elapsed Time Length other than ``4`` or ``6`` (:rfc:`4340#section-13.2`)
       and a CCID 3 Loss Event Rate or Receive Rate Length other than ``6``
       (:rfc:`4342#section-8.5`, :rfc:`4342#section-8.3`) warn on a parse and
       are refused on a construction, and the option is read by its Length.
       Those two are checked whatever CCID was negotiated, which a packet
       cannot tell, as Wireshark's ``dissect_options`` does: though
       :rfc:`4340#section-10.3` lets another CCID give them another meaning, a
       construction of either at a Length other than ``6`` is refused under any
       CCID. A Loss Intervals Length is not checked, as
       :rfc:`4342#section-8.6` leaves it variable
   * -
     - ``wireshark``
     - as unset, as ``dissect_options`` flags each with
       ``ei_dccp_option_len_bad`` and reads on, and checks no Loss Intervals
       Length either; but an NDP Count of Length ``2`` is refused, as on a
       protocol tree its zero-octet ``FT_UINT64`` makes ``get_uint64_value``
       throw ``ReportedBoundsError`` (:file:`dissectors/packet-dccp.c`,
       :file:`proto.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no DCCP: ``IP.unpack`` and ``IP6.unpack``
       keep the payload of protocol 33 as octets, as ``__load_protos`` finds
       no module for its ``IP_PROTO_SEP`` (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no DCCP layer: ``IP`` and ``IPv6`` keep the
       payload of protocol 33 as ``Raw``, through
       ``Packet.default_payload_class`` and ``ipv6nhcls``
       (:file:`scapy/packet.py`, :file:`scapy/layers/inet6.py`)
   * - TCP, an option's Length,
       :func:`~pcapkit.protocols.transport.tcp.schema.option_length_mimic`
     - unset
     - one that disagrees with the fields its RFC fixes ends at its Length, its
       surplus kept or itself read short, and is warned of on a parse and
       refused on a construction (:rfc:`9293#section-3.2`)
   * -
     - ``wireshark``
     - as unset, as ``tcp_option_len_check`` flags it (:issue:`3316`); a
       Partial Order or Alternate Checksum Request option is read and built
       silently, as ``tcp.option`` registers no dissector for it; a Multipath
       TCP option is read and built silently, but a short DSS, MP_FAIL or
       MP_FASTCLOSE, or another subtype whose Length ends before its subtype's
       octet, or MP_CAPABLE's before its flags, is refused, as
       ``dissect_tcpopt_mptcp`` reads those within the Length
       (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` steps over
       each option by its Length and keeps a value of another size as octets
       (:file:`scapy/layers/inet.py`)
   * - IPv4, an option's Length,
       :func:`~pcapkit.protocols.internet.ipv4.schema.option_length_mimic`
     - unset
     - as for TCP (:rfc:`791#section-3.1`)
   * -
     - ``wireshark``
     - a long one is as unset, as ``ip_fixed_option_header`` flags it; a short
       one is refused, as its dissector reads its fields past the Length
       ``dissect_ip_options`` hands it (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP.unpack`` keeps the options as
       raw octets (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - a Stream ID, MTU Probe, MTU Reply, Traceroute, Address Extension or
       Router Alert option, whose class ``IPOption.dispatch_hook`` picks by
       the option number, ``option & 0x1f``, is read and built silently by its
       fields, the next option where they end, as ``IPOption.extract_padding``
       hands the rest on; another, or one whose fields run past the options,
       of which Scapy keeps the rest as ``Raw``, by its Length, silently.
       Scapy reads a Security option as RFC 791's, a Timestamp option as one
       entry, and a route of Length 2 through a negative length, which
       :mod:`pcapkit` does not follow, as its fields there are RFC 1108's or
       sized by the Length (:file:`scapy/layers/inet.py`)
   * - HOPOPT and IPv6-Opts, an option's ``Opt Data Len``,
       :func:`~pcapkit.protocols.internet.ipv6_ext.schema.option_length_mimic`
     - unset
     - as for TCP (:rfc:`8200#section-4.2`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_opts`` flags the octets a long one leaves and
       goes on at a short one's Length, which ``ei_ipv6_opt_invalid_len``
       flags, reading its fields past the header into what follows it
       (:issue:`3316`); one whose fields run past the end of the data is
       refused, as reading them throws, and a Line Identification option
       with data is read and built silently, as ``dissect_opt_lio`` clamps
       its Line ID to the Length. This follows ``dissect_opts`` as of
       Wireshark commit ``db604f140fd1``; Wireshark 4.6.10 instead goes on
       where a short option's fields end (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6OptsHeader.unpack`` steps over
       each option by its Length (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - a Router Alert, RPL (``0x63``), Jumbo Payload or Home Address option
       is read and built silently by its fields, the next option where they
       end, as its class's ``extract_padding`` hands the rest on; another, or
       one whose fields run past the options, of which ``_OptionsField`` keeps
       the rest as ``Raw``, by its Length, silently, as ``HBHOptUnknown``
       reads it (:file:`scapy/layers/inet6.py`)
   * - ICMPv6, a Neighbor Discovery option's Length,
       :func:`~pcapkit.protocols.internet.icmpv6.schema.nd_option_length_mimic`
     - unset
     - as for TCP (:rfc:`4861#section-4.6`)
   * -
     - ``wireshark``
     - a long one is as unset, as ``dissect_icmpv6_nd_opt`` flags the octets
       it leaves, but for an RDNSS option, whose addresses it reads to the
       Length; a short one is read and built silently, its fields read past
       it, and refused where they run past the data
       (:file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no Neighbor Discovery option
       (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - a Prefix Information, MTU, Advertisement Interval, Home Agent
       Information or PREF64 option is read and built silently by its fields,
       the octets after them read as the next option, as its class's
       ``guess_payload_class`` hands them on; another, or one whose fields run
       past the message, by its Length, silently. An option after it of
       Length 0, which Scapy reads as ``ICMPv6NDOptUnknown``, :mod:`pcapkit`
       refuses, as :rfc:`4861#section-4.6` has a node discard such a message
       (:file:`scapy/layers/inet6.py`)
   * - SCTP, a chunk's Length,
       :func:`~pcapkit.protocols.transport.sctp.schema.chunk_length_mimic`
     - unset
     - as for TCP, the Length padded to 4 octets (:rfc:`9260#section-3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_sctp_chunk`` flags none;
       a SACK or SHUTDOWN whose fields run past its padded Length is refused,
       as ``dissect_sack_chunk`` reads the blocks its counts give and
       ``dissect_shutdown_chunk`` its TSN (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``SCTP.unpack`` steps over each
       chunk by its Length and keeps its value raw. DPKT pads only a DATA
       chunk's Length, which :mod:`pcapkit` does not follow, as it would
       misread a padded chunk of another type (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - it is read and built silently by its Length. Scapy hands on what
       follows a class of fixed or counted fields and sizes another's value
       by its Length, which :mod:`pcapkit` follows only as far as the Length,
       as its chunks size their padding by it (:file:`scapy/layers/sctp.py`)
   * - SCTP, a parameter's or error cause's Length,
       :func:`~pcapkit.protocols.transport.sctp.schema.parameter_length_mimic`,
       :func:`~pcapkit.protocols.transport.sctp.schema.heartbeat_parameter_length_mimic`
       and :func:`~pcapkit.protocols.transport.sctp.schema.cause_length_mimic`
     - unset
     - as for a chunk (:rfc:`9260#section-3.2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_parameters`` and
       ``dissect_error_causes`` hand each one on padded to 4 octets, the last
       what is left of its chunk's Length; one whose fields run past those is
       refused, as reading them throws, its list kept as octets as for any
       refused item (:issue:`3221`). A last parameter whose Length leaves
       padding inside its chunk's Length is as unset, as
       ``dissect_parameter`` flags it with
       ``ei_sctp_parameter_padding``; so is a HEARTBEAT's first parameter its
       chunk's value outlasts, as ``dissect_heartbeat_chunk`` hands it the
       value as its last parameter, refusing one whose fields run past the
       value, and those after it, which Wireshark reads none of.
       ``dissect_error_cause`` flags no cause (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - as unset: ``SCTP.unpack`` keeps a chunk's value raw (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - an IPv4 Address, IPv6 Address, Cookie Preservative or Forward-TSN
       Supported parameter is read and built silently by its fields, with no
       padding, whatever its Length, the next where they end, as
       ``_SCTPChunkParam.extract_padding`` hands the rest on; another, or one
       whose fields, padded as its Length gives, run past the list, of which
       ``ChunkParamField`` keeps the rest as ``Raw``, by its Length, silently.
       One whose fields alone reach into its chunk's padding keeps the list as
       octets, as Scapy keeps those its chunk's Length leaves as ``Raw``. A
       list the next item of which then fails to frame is kept as octets,
       where Scapy keeps the rest as ``Raw``, which :mod:`pcapkit` does not
       follow, as it keeps a list holding an item it cannot read whole
       (:issue:`3221`); so is one holding another parameter whose Length is
       below its four-octet header, its value sized by a negative length,
       which :mod:`pcapkit` does not follow, as that value takes in the items
       after it. An error cause is as unset, as ``SCTPChunkError`` and
       ``SCTPChunkAbort`` keep the causes as octets
       (:file:`scapy/layers/sctp.py`)
   * - PCAP-NG, an option's or NRB record's Length,
       :func:`~pcapkit.protocols.misc.pcapng.schema.area_length_mimic`
     - unset
     - as for TCP, the Length padded to 4 octets, in every block's area
       (draft-ietf-opsawg-pcapng-06 section 3.5)
   * -
     - ``wireshark``
     - it is read and built silently, as ``pcapng_process_options`` steps over
       each option by its padded Length and ``pcapng_process_uint8_option``
       and its siblings skip a value of another size. A custom option short
       of its PEN, an empty ``if_filter``, a packet block's ``flags``,
       ``hash``, ``dropcount``, ``packetid``, ``queue`` or ``verdict`` option
       of another size, and an NRB IPv4 or IPv6 record short of its address,
       are refused, the area kept as captured; Wireshark's
       ``WTAP_ERR_BAD_FILE`` ends the read, which :mod:`pcapkit` does not
       follow, as it would lose every block after. An NRB end record ends the
       records, the options read after its header, as
       ``pcapng_read_name_resolution_block`` reads them
       (:file:`wiretap/pcapng.c`)
   * -
     - ``dpkt``
     - one of an SHB, IDB, EPB or PB is read and built silently, as
       ``PcapngOption.unpack`` reads it by its Length, but an ``if_tsresol`` or
       ``if_tsoffset`` of another size is refused, as ``Reader.__init__``
       unpacks it. DPKT unpacks the first IDB's alone, which :mod:`pcapkit`
       does not follow, as a block's options know no place in the file;
       another block's are as unset, as ``Reader.__iter__`` skips its block
       (:file:`dpkt/pcapng.py`)
   * -
     - ``scapy``
     - one of an SHB, IDB or EPB is read and built silently, as
       ``RawPcapNgReader._read_options`` reads it by its padded Length, but an
       ``opt_endofopt`` or ``if_tsresol`` of another size is as unset, as Scapy
       warns of it, and an ``epb_flags`` one is refused, as
       ``_read_block_epb`` raises :exc:`EOFError`, but for one of Length 0,
       which it skips as empty; another block's is as unset, as Scapy reads
       none of its options (:file:`scapy/utils.py`)
   * - Mobility Header, an option's ``Option Length``,
       :func:`~pcapkit.protocols.internet.mh.schema.option_length_mimic`, and an
       ANI sub-option's,
       :func:`~pcapkit.protocols.internet.mh.schema.ani_suboption_length_mimic`
     - unset
     - as for TCP, in every option and sub-option list
       (:rfc:`6275#section-6.2.1`)
   * -
     - ``wireshark``
     - a long one is as unset, as ``mip6_fixed_option_header`` flags it, but an
       MN-ID, GRE Key or Redirect option is read and built silently; a short
       one is refused, as its dissector reads past the Length
       ``dissect_mipv6_options`` hands it, but an MN-ID option is read and
       built silently, and a Care-of Test or Delegated Mobile Network Prefix
       option is as unset. A type no ``mip6.option`` dissector is registered
       for is as unset, and so is every sub-option list but ANI's, whose
       Network-Identifier and Geo-Location sub-options are read and built
       silently by their fields, the next one where they end, as
       ``dissect_pmip6_opt_acc_net_id`` reads them
       (:file:`dissectors/packet-mip6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no Mobility Header (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - an option ``moboptcls`` maps to a class of fixed fields, Binding
       Refresh Advice to Care-of Test Init, is read and built silently by
       them, the next one where they end, as ``_MIP6OptAlign.extract_padding``
       hands the rest on; another, or one whose fields run past the options,
       by its Length, silently. The sub-option lists, which Scapy reads none
       of, are as unset (:file:`scapy/layers/inet6.py`)
   * - HIP, a parameter's ``Length``,
       :func:`~pcapkit.protocols.internet.hip.schema.parameter_length_mimic`
     - unset
     - as for TCP (:rfc:`7401#section-5.2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_hip_common`` steps over
       each parameter by its Length and ``dissect_hip_tlv`` checks the Length
       of none the list reports. Its ``ei_hip_tlv_host_id_hdr_alg`` flags a
       HOST_ID's algorithm, whatever its Length, and
       ``ei_hip_tlv_sig_len`` a version 2 HIP_SIGNATURE shorter than its
       algorithm, which :mod:`pcapkit` refuses under every value, as its
       signature's length runs negative. A short one whose fields run past
       the packet throws, which :mod:`pcapkit` does not follow, as its fields
       sized by the Length do not tell where Wireshark's end
       (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP: ``IP6.unpack`` reads the extension
       headers ``EXT_HDRS`` lists, which leave it out (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer: ``IPv6`` hands its payload on
       as ``Raw`` (:file:`scapy/layers/inet6.py`)

Whatever the value, IPv4 reassembly reports no whole datagram (:issue:`2961`), and
TCP flow tracing opens a new flow on a SYN that reuses a flow's endpoints, as
Wireshark does (:issue:`2962`).

Availability
------------

A third-party engine needs its backing package, and some are harder to obtain
than a plain :program:`pip install` suggests. Without it, :mod:`pcapkit` warns
with an :class:`~pcapkit.utilities.warnings.EngineWarning` and falls back to its
own parser instead of the engine requested.

+-----------------------------------------------------------------+---------------------------------------------------------------+
| Engine                                                          | What it needs beyond ``pip install``                          |
+=================================================================+===============================================================+
| :class:`~pcapkit.foundation.engines.pcap.PCAP`,                 | nothing -- built in                                           |
| :class:`~pcapkit.foundation.engines.pcapng.PCAPNG`              |                                                               |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.dpkt.DPKT`,                 | nothing -- both are pure Python, and neither                  |
| :class:`~pcapkit.foundation.engines.scapy.Scapy`                | overrides ``unsupported_reason()``                            |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pyshark.PyShark`            | Wireshark's :program:`tshark` binary -- on ``PATH``, or       |
|                                                                 | wherever |pyshark|_'s :file:`config.ini` points -- **and**    |
|                                                                 | Python **3.13 or older**: |pyshark|_ 0.6 builds its event     |
|                                                                 | loop with :func:`asyncio.get_event_loop`, which raises from   |
|                                                                 | 3.14                                                          |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pypcap.PyPCAP`              | :manpage:`libpcap(3)` headers and library, a C compiler, and  |
|                                                                 | Python **3.11 or older** -- ``pypcap`` 1.3.0 publishes no     |
|                                                                 | wheel and its pre-generated :file:`pcap.c` does not compile   |
|                                                                 | on 3.12+                                                      |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT`            | a system ``libpcap.so.1`` at *run* time -- nothing to build,  |
|                                                                 | since ``pcap-ct`` and ``libpcap`` ship pure-Python wheels,    |
|                                                                 | but see the warning below: the vendored library those wheels  |
|                                                                 | carry is not what gets loaded by default                      |
+-----------------------------------------------------------------+---------------------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile`      | Python **3.11 or older** -- ``pypcapfile`` 0.12.0 imports the |
|                                                                 | ``imp`` module, removed in Python 3.12                        |
+-----------------------------------------------------------------+---------------------------------------------------------------+

A constraint an import cannot reveal is enforced by overriding
:meth:`~pcapkit.foundation.engines.engine.EngineBase.unsupported_reason`, which
the :class:`~pcapkit.foundation.extraction.Extractor` constructor consults
*before* the import test, so an engine that cannot run here gives one warning
naming the cause and a fall back to the built-in parser.
:class:`~pcapkit.foundation.engines.pyshark.PyShark` checks its Python ceiling and for
``tshark``, :class:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile` its Python ceiling,
and :class:`~pcapkit.foundation.engines.pypcap.PyPCAP` and
:class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` which distribution owns |pcap|_ and
whether it loads at all -- for :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT`, whether
a system ``libpcap`` is present (:issue:`2132`).
:class:`~pcapkit.foundation.engines.pypcap.PyPCAP` deliberately has no Python ceiling
check, though upstream cannot be installed on 3.12 or newer: what matters is which
distribution is present, and a version check would refuse a working build.

.. _engine-selection:

The constructor settles the engine in this order, each fallback with its own warning:

.. mermaid::

   flowchart TD
       REQ["engine= name, lowercased,<br/>'default' when not given,<br/>RegistryError when not a str"]
       K{"a name in<br/>Extractor.\_\_engine\_\_?"}
       U{"unsupported\_reason()<br/>gives a reason?"}
       W2["EngineWarning:<br/>not supported on this interpreter"]
       I{"import\_test(module)<br/>imports it?"}
       W3["EngineWarning: not installed"]
       RUN["the requested engine runs"]
       D{"default or pcapkit?"}
       W1["EngineWarning:<br/>unsupported extraction engine"]
       DEF["the default engine"]
       M{"the input's magic number"}
       PCAP["built-in PCAP engine"]
       PCAPNG["built-in PCAP-NG engine"]
       FE["FormatError: unknown file format"]

       REQ --> K
       K -->|yes| U
       U -->|yes| W2 --> DEF
       U -->|no| I
       I -->|yes| RUN
       I -->|no| W3 --> DEF
       K -->|no| D
       D -->|yes| DEF
       D -->|no| W1 --> DEF
       DEF --> M
       M -->|PCAP| PCAP
       M -->|PCAP-NG| PCAPNG
       M -->|neither| FE

       click RUN "../extraction.html#pcapkit.foundation.extraction.Extractor.run"
       click DEF "../extraction.html#pcapkit.foundation.extraction.Extractor.run"
       click I "../extraction.html#pcapkit.foundation.extraction.Extractor.import_test"

.. seealso::

   The :ref:`engine prerequisites <engine-prerequisites>` cover installation in
   full, including how ``pypcap``'s :file:`setup.py` looks for :file:`pcap.h` and
   why a Homebrew ``libpcap`` is not always found.

Choosing Between PyPCAP and PCAP_CT
-----------------------------------

:class:`~pcapkit.foundation.engines.pypcap.PyPCAP` and
:class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` read the same
:manpage:`libpcap(3)` interface from two independent distributions, both
installing a top-level |pcap|_ module. They are separate engines because they are
separate projects, with different install requirements and interpreter coverage:

+---------------------------------------------------------------+---------------------+-------------------+---------------------------------------------------+
| Engine (``engine=``)                                          | Distribution        | Python            | What it needs                                     |
+===============================================================+=====================+===================+===================================================+
| :class:`~pcapkit.foundation.engines.pypcap.PyPCAP`            | `PyPCAP`_ 1.3.0     | 3.11 or older     | to build: a C compiler, ``pcap.h`` and a system   |
| (``'pypcap'``)                                                | (stable)            |                   | libpcap -- no wheels are published                |
+---------------------------------------------------------------+---------------------+-------------------+---------------------------------------------------+
| :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT`          | `pcap-ct`_ 1.3.0b3  | 3.10 and newer    | to install: nothing -- ``py3-none-any`` wheels.   |
| (``'pcap_ct'``)                                               | + `libpcap`_        |                   | At run time: a system ``libpcap.so.1`` all the    |
|                                                               | 1.11.0b29 (**beta**)|                   | same -- see the warning below                     |
+---------------------------------------------------------------+---------------------+-------------------+---------------------------------------------------+

Neither engine dissects anything, so both have the same gaps -- **no reassembly
and no flow tracing unless an adapter is registered, whichever is installed** -- a
property of :manpage:`libpcap(3)` rather than of the distribution. Pick on
availability, not on features.

.. warning::

   :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` needs no toolchain to *install*,
   but needs a system :manpage:`libpcap(3)` to *run*. `libpcap`_ ships a vendored
   :file:`libpcap.so` and, as published, does not use it: its :file:`libpcap.cfg` says
   ``LIBPCAP = None``, which sends the loader to :func:`ctypes.util.find_library`. With no
   system library, ``import pcap`` raises :exc:`OSError` rather than
   :exc:`ImportError`, which :meth:`PCAP_CT.unsupported_reason
   <pcapkit.foundation.engines.pcap_ct.PCAP_CT.unsupported_reason>` turns into an
   ordinary fall back to the :term:`default engine` instead of a hard error.

**The two distributions collide, so install exactly one.** Both own the top-level
|pcap|_ module, and pip installs both -- on Python 3.10, the ``pcap-ct`` package
then wins the import and upstream's extension module is unreachable. Each engine
therefore detects which distribution it got, via
:func:`pcapkit.foundation.engines._pcap_backend.probe`, and:

* reports it -- :attr:`PyPCAP.backend
  <pcapkit.foundation.engines.pypcap.PyPCAP.backend>` and
  :attr:`PCAP_CT.backend <pcapkit.foundation.engines.pcap_ct.PCAP_CT.backend>`
  name the distribution, version and file in use, so a bug report about
  "the pypcap engine" says which one ran;
* declines to run on the other, through ``unsupported_reason()``, naming the
  ``engine=`` string that wants it, and likewise on a |pcap|_ that is installed
  but cannot load, falling back to the :term:`default engine` rather than letting
  the import error escape; and
* warns with an :class:`~pcapkit.utilities.warnings.EngineWarning` when both are
  installed, since that leaves one engine permanently unselectable and nothing
  else would explain why.

.. _PCAP-NG: https://wiki.wireshark.org/Development/PcapNg
.. _libpcap: https://pypi.org/project/libpcap/
