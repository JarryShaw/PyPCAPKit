================
Built-in Support
================

Each reassembly or flow tracing adapter below returns the data its
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` for a frame it
cannot use.

PCAP Tools
==========

.. module:: pcapkit.toolkit.pcap

:mod:`pcapkit.toolkit.pcap` contains the adapters for the PCAP format. The TCP
adapters here and in
:mod:`pcapkit.toolkit.pcapng` read the segment with
:func:`~pcapkit.toolkit.pcap.tcp_segment`, the IPv4 reassembly ones the datagram with
:func:`~pcapkit.toolkit.pcap._ipv4_datagram`, the UDP flow tracing ones the datagram
with :func:`~pcapkit.toolkit.pcap._carrier`, the DTLS ones the record with
:func:`~pcapkit.toolkit.pcap._dtls_fragments`, the SCTP reassembly ones the packet
with :func:`~pcapkit.toolkit.pcap._sctp_fragments`, the UDP FRAG reassembly ones the
fragment with :func:`~pcapkit.toolkit.pcap._udp_fragment`, and the SCTP flow tracing ones
with :func:`~pcapkit.toolkit.pcap._sctp_flow`. The TLS adapters of every engine keep
the TCP ones' records of a TLS stream with :func:`~pcapkit.toolkit.pcap._tls_segment`,
and the SCTP adapters of every engine stop reading a packet's chunks where
:func:`~pcapkit.toolkit.pcap._sctp_stops` says.

.. autofunction:: pcapkit.toolkit.pcap.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.pcap.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.pcap.tcp_reassembly

.. autofunction:: pcapkit.toolkit.pcap.dtls_reassembly

.. autofunction:: pcapkit.toolkit.pcap.sctp_reassembly

.. autofunction:: pcapkit.toolkit.pcap.tls_reassembly

.. autofunction:: pcapkit.toolkit.pcap.udp_reassembly

.. autofunction:: pcapkit.toolkit.pcap.tcp_traceflow

.. autofunction:: pcapkit.toolkit.pcap.udp_traceflow

.. autofunction:: pcapkit.toolkit.pcap.ip_traceflow

.. autofunction:: pcapkit.toolkit.pcap.sctp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pcap.tcp_segment

.. autofunction:: pcapkit.toolkit.pcap._carrier

.. autofunction:: pcapkit.toolkit.pcap._fragment

.. autofunction:: pcapkit.toolkit.pcap._ipv4_datagram

.. autofunction:: pcapkit.toolkit.pcap._dtls_fragments

.. autofunction:: pcapkit.toolkit.pcap._sctp_stops

.. autofunction:: pcapkit.toolkit.pcap._sctp_fragments

.. autofunction:: pcapkit.toolkit.pcap._sctp_flow

.. autofunction:: pcapkit.toolkit.pcap._tls_segment

.. autofunction:: pcapkit.toolkit.pcap._udp_fragment

.. autoclass:: pcapkit.toolkit.pcap.TCPSegment
   :members:
   :show-inheritance:

.. _mimic-mode-toolkit-pcap:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - SCTP reassembly and flow tracing, :func:`~pcapkit.toolkit.pcap._sctp_stops`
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
       :data:`~pcapkit.toolkit.mimic._SCAPY_SCTP_CHUNKS`)

Mimic Mode Tables
-----------------

.. module:: pcapkit.toolkit.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.toolkit.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.toolkit.mimic._SCAPY_SCTP_CHUNKS

PCAP-NG Tools
=============

.. module:: pcapkit.toolkit.pcapng

:mod:`pcapkit.toolkit.pcapng` contains the adapters for the PCAP-NG format.

.. autofunction:: pcapkit.toolkit.pcapng.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.tcp_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.dtls_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.sctp_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.tls_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.udp_reassembly

.. autofunction:: pcapkit.toolkit.pcapng.tcp_traceflow

.. autofunction:: pcapkit.toolkit.pcapng.udp_traceflow

.. autofunction:: pcapkit.toolkit.pcapng.ip_traceflow

.. autofunction:: pcapkit.toolkit.pcapng.sctp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pcapng.block2frame
