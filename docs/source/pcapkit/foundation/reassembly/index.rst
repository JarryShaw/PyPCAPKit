==================
Packets Reassembly
==================

.. module:: pcapkit.foundation.reassembly

:mod:`pcapkit.foundation.reassembly` implements datagram reassembly
of IP packets, TCP segments, DTLS handshake messages, SCTP user messages, TLS
records and UDP FRAG fragments, based on the algorithms described in :rfc:`791`,
:rfc:`815`, :rfc:`6347`, :rfc:`9260`, :rfc:`8260`, :rfc:`9846` and :rfc:`9868`.

.. seealso::

   :doc:`../../../ext`, on customisation and extension.

.. toctree::
   :maxdepth: 2

   reassembly
   ip/index
   tcp
   dtls
   sctp
   tls
   udp

Every reassembly class subclasses
:class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase`, reassembling
extracted fragments into whole datagrams:

.. mermaid::

   flowchart TD
       accTitle: The Reassembly Class Hierarchy
       accDescr {
           Flowchart: ReassemblyMeta is the metaclass of ReassemblyBase, the base of the
           built-in reassemblies TCP, DTLS, SCTP, TLS, UDP and IP, whose subclasses are IPv4
           and IPv6, and of Reassembly, which user customisation derives.
       }

       A{{ReassemblyMeta}} -.->|metaclass| B(ReassemblyBase)

       subgraph built-in [Built-in Reassemblies]
           direction TB

           TCP
           DTLS
           SCTP
           TLS
           UDP
           IP --> IPv4 & IPv6
           TCP ~~~ DTLS ~~~ SCTP ~~~ TLS ~~~ UDP ~~~ IP
       end
       B --> built-in

       B --> C(Reassembly)
       C --> D([user customisation ...])

       click A "reassembly.html#pcapkit.foundation.reassembly.reassembly.ReassemblyMeta"
       click B "reassembly.html#pcapkit.foundation.reassembly.reassembly.ReassemblyBase"
       click C "reassembly.html#pcapkit.foundation.reassembly.reassembly.Reassembly"
       click D "../../../ext.html#reassembly-and-flow-tracing"

       click IP "ip/ip.html#pcapkit.foundation.reassembly.ip.reassembly.IP"
       click IPv4 "ip/ipv4.html#pcapkit.foundation.reassembly.ipv4.reassembly.IPv4"
       click IPv6 "ip/ipv6.html#pcapkit.foundation.reassembly.ipv6.reassembly.IPv6"
       click TCP "tcp.html#pcapkit.foundation.reassembly.tcp.reassembly.TCP"
       click DTLS "dtls.html#pcapkit.foundation.reassembly.dtls.reassembly.DTLS"
       click SCTP "sctp.html#pcapkit.foundation.reassembly.sctp.reassembly.SCTP"
       click TLS "tls.html#pcapkit.foundation.reassembly.tls.reassembly.TLS"
       click UDP "udp.html#pcapkit.foundation.reassembly.udp.reassembly.UDP"

Auxiliary Data
==============

.. autoclass:: pcapkit.foundation.reassembly.ReassemblyManager
   :members:
   :show-inheritance:

.. module:: pcapkit.foundation.reassembly.data

.. versionremoved:: 1.7.0

   ``pcapkit.foundation.reassembly.data.data``, with no alias: the module moved here.
   The ``IP_*``, ``TCP_*`` and ``DTLS_*`` data models
   ``pcapkit.foundation.reassembly.data`` collected, with no alias: each reassembly
   class's are in the ``data`` module of its own package, such as
   :mod:`pcapkit.foundation.reassembly.tcp.data` (:issue:`2882`).

.. currentmodule:: pcapkit.foundation.reassembly

.. autoclass:: pcapkit.foundation.reassembly.data.ReassemblyData
   :members:
   :show-inheritance:

.. _reassembly-submissions:

What submits a buffer, and how its holes at that point pick the
:class:`~pcapkit.foundation.reassembly.data.Completion` it reports:

.. mermaid::

   flowchart TD
       accTitle: Buffer Submission and Completion
       accDescr {
           Flowchart: a buffer is submitted when IP has every octet, or TCP and TLS a
           FIN and every octet below it, when a session is torn down by a TCP RST, a TCP
           SYN on a buffered 4-tuple, or a whole IPv4 datagram with DF clear reusing the
           BUFID, when a TCP segment farther than TCP_GAP_LIMIT from its buffer splits
           the stream, when a DTLS fragment's length or type disagrees with the message
           held under its message_seq, and, as overlap=True, when an IPv6 fragment
           overlaps another, not as an exact duplicate, unless mimicking Wireshark, or
           ends the datagram before octets received for it, unless mimicking Wireshark
           or Scapy, or, mimicking Scapy, an IPv4 fragment with MF clear leaves its
           datagram a gap or an overlap. It is also submitted, as expired=True, by
           Reassembly.expire, as the Extractor advances every reassembler to each
           frame's timestamp, once the timeout has passed since its first fragment, and
           when .datagram or fetch() is read outside a callback while buffers are
           outstanding. submit(buffer) reports OVERLAP on an overlap, COMPLETE with no
           holes left, TIMEOUT when submitted by expire, and PARTIAL otherwise. Without
           a submit, a whole DTLS or SCTP message, a whole UDP FRAG datagram and a TLS
           record whole at the boundary are reported COMPLETE, and a UDP FRAG fragment
           conflicting with the data held OVERLAP. Each outcome's datagrams are stored,
           unless submitted for a read, then passed to each __callback_fn__.
       }

       subgraph trig ["What submits a buffer"]
           direction TB
           T1["IP: every octet received<br/>TCP, TLS: a FIN and every octet below it"]
           T2["a session torn down: a TCP RST,<br/>a TCP SYN on a buffered 4-tuple,<br/>a whole IPv4 datagram, DF clear,<br/>reusing the BUFID"]
           T3["a TCP segment farther than TCP_GAP_LIMIT<br/>from its buffer: the stream splits"]
           T4["a DTLS fragment whose length or type disagrees<br/>with the message held under its message_seq"]
           T5["an IPv6 fragment, unless mimicking Wireshark,<br/>overlapping another, not an exact duplicate:<br/>overlap=True"]
           T9["an IPv6 fragment, unless mimicking Wireshark<br/>or Scapy, ending the datagram before octets<br/>received for it: overlap=True"]
           T8["mimicking Scapy, an IPv4 fragment with MF clear<br/>whose datagram's fragments leave a gap<br/>or an overlap: overlap=True"]
           T6["Reassembly.expire, as the Extractor advances<br/>every reassembler to each frame's timestamp:<br/>the timeout passed since a buffer's<br/>first fragment, expired=True"]
           T7[".datagram or fetch() read outside a callback<br/>while buffers are outstanding"]
           T1 ~~~ T2 ~~~ T3 ~~~ T4 ~~~ T5 ~~~ T9 ~~~ T8 ~~~ T6 ~~~ T7
       end
       T1D["DTLS, SCTP: a message whole<br/>UDP FRAG: a datagram whole<br/>TLS: a record whole at the boundary"]
       T1O["UDP FRAG: a fragment conflicting<br/>with the data held"]
       SUB["submit(buffer)"]
       Q1{"overlap?"}
       Q2{"no holes left?"}
       Q3{"submitted by expire?"}
       OV["OVERLAP"]
       CO["COMPLETE"]
       TO["TIMEOUT"]
       PA["PARTIAL"]
       CB["datagrams stored, unless submitted for a read,<br/>then each __callback_fn__ called with them"]

       trig --> SUB
       T1D --> CO
       T1O --> OV
       SUB --> Q1
       Q1 -->|yes| OV
       Q1 -->|no| Q2
       Q2 -->|yes| CO
       Q2 -->|no| Q3
       Q3 -->|yes| TO
       Q3 -->|no| PA
       OV & CO & TO & PA --> CB

       click SUB "reassembly.html#pcapkit.foundation.reassembly.reassembly.Reassembly.submit"
       click T6 "reassembly.html#pcapkit.foundation.reassembly.reassembly.Reassembly.expire"
       click T7 "reassembly.html#pcapkit.foundation.reassembly.reassembly.Reassembly.fetch"
       click OV "index.html#pcapkit.foundation.reassembly.data.Completion.OVERLAP"
       click CO "index.html#pcapkit.foundation.reassembly.data.Completion.COMPLETE"
       click TO "index.html#pcapkit.foundation.reassembly.data.Completion.TIMEOUT"
       click PA "index.html#pcapkit.foundation.reassembly.data.Completion.PARTIAL"

.. autoclass:: pcapkit.foundation.reassembly.data.Completion
   :show-inheritance:

   .. autoattribute:: COMPLETE
   .. autoattribute:: PARTIAL
   .. autoattribute:: TIMEOUT
   .. autoattribute:: OVERLAP

.. autoclass:: pcapkit.foundation.reassembly.data.Deferred
   :members:
   :show-inheritance:
