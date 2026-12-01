IPv6 Datagram Reassembly
========================

.. module:: pcapkit.foundation.reassembly.ipv6
.. module:: pcapkit.foundation.reassembly.ipv6.reassembly

:mod:`pcapkit.foundation.reassembly.ipv6.reassembly` contains
:class:`~pcapkit.foundation.reassembly.ipv6.reassembly.IPv6` only, which reconstructs
fragmented IPv6 packets back to origin; see :doc:`ip`.

.. autoclass:: pcapkit.foundation.reassembly.ipv6.reassembly.IPv6
   :no-members:
   :show-inheritance:

   .. autoattribute:: __callback_fn__
      :no-value:

   .. rubric:: Defaults

   .. autoattribute:: __protocol_name__
   .. autoattribute:: __protocol_type__
   .. autoattribute:: __timeout__
   .. autoattribute:: __isolate_atomic__
   .. autoattribute:: __discard_overlap__

Terminology
-----------

.. glossary::

   reasm.ipv6.packet
       Data structure for **IPv6 datagram reassembly**
       (:meth:`IPv6.reassembly <pcapkit.foundation.reassembly.reassembly.Reassembly.reassembly>`)
       is as follows, with ``ipv6_info`` the IPv6
       :attr:`~pcapkit.protocols.protocol.Protocol.info` and
       ``ipv6_frag_info`` the Fragment header's:

       .. code-block:: python

          hdr_len = ipv6_info.hdr_len - ipv6_frag.length
          payload = bytearray(ipv6_info.fragment.payload)

          packet_dict = dict(
            bufid = (
                ipv6_info.src,              # source IP address
                ipv6_info.dst,              # destination IP address
                ipv6_frag_info.id,          # identification
                ipv6_frag_info.next,        # next header field in IPv6 Fragment Header
            ),
            num = frame.info.number,        # original packet range number
            fo = ipv6_frag_info.offset,     # fragment offset, in octets
            ihl = hdr_len,                  # header length, only headers before IPv6-Frag
            mf = ipv6_frag_info.mf,         # more fragment flag
            tl = hdr_len + len(payload),    # total length, header includes
            header = ipv6_info.fragment
                     .header[:hdr_len],     # raw bytes type header before IPv6-Frag
            payload = payload,              # raw bytearray type payload after IPv6-Frag
            timestamp = float(
                frame.info.time_epoch),     # capture timestamp
          )

       .. note::

          ``ihl``, ``header`` and ``tl`` all stop short of the 8-octet Fragment
          header, because :rfc:`8200#section-4.5` says it is not present in the
          reassembled packet. :attr:`IPv6.hdr_len <pcapkit.protocols.internet.ipv6.data.IPv6.hdr_len>`
          does count it -- it is a header length, and the Fragment header is one
          of the extension headers it has walked -- so the ``pcap`` and
          ``pcapng`` adapters subtract it back off. The ``dpkt`` and ``scapy``
          adapters leave it out of those fields too, but as best effort,
          not as a contract (:issue:`1687`).

       .. note::

          ``tl`` is derived from the captured payload, not from the Payload
          Length field, so a fragment the snapshot length cut does not show it
          in ``tl``. A non-final fragment must carry a multiple of 8 octets
          (:rfc:`8200#section-4.5`), so reassembly does not count the partial
          last block of one that ends mid-block as received: the datagram
          stays incomplete, rather than completing with zeros where the cut
          octets were (:issue:`1567`). A cut *final* fragment cannot be told
          from a whole one.

       .. note::

          The reassembly key is the Fragment header's *Identification*
          (:rfc:`8200#section-4.5`), not the IPv6 header's *Flow Label*. The
          label is optional and routinely zero, so keying on it collapses
          every datagram between one address pair into a single buffer and
          interleaves their fragments.

   reasm.ipv6.datagram
       Data structure for **reassembled IPv6 datagram** (element from
       :attr:`IPv6.datagram <pcapkit.foundation.reassembly.reassembly.Reassembly.datagram>`
       *tuple*) is as follows:

       .. code-block:: text

          (tuple) datagram
           |--> (Info) data
           |     |--> 'completed' : (Completion) COMPLETE --> reassembled in whole
           |     |--> 'id' : (Info) original packet identifier
           |     |            |--> 'src' --> (IPv6Address) ipv6.src
           |     |            |--> 'dst' --> (IPv6Address) ipv6.dst
           |     |            |--> 'id' --> (int) ipv6_frag.id
           |     |            |--> 'proto' --> (TransType) ipv6_frag.next
           |     |--> 'index' : (tuple) packet numbers
           |     |               |--> (int) original packet range number
           |     |--> 'header' : (bytes) header before IPv6-Frag
           |     |--> 'payload' : (bytes) reassembled IPv6 payload
           |     |--> 'packet' : (Protocol) parsed reassembled payload
           |     |--> 'conflict' : (tuple) octet ranges on which two fragments disagreed
           |     |                  |--> (tuple) (first, last), absolute and inclusive
           |     |                  |--> ...
           |--> (Info) data
           |     |--> 'completed' : (Completion) PARTIAL, TIMEOUT or OVERLAP --> incomplete
           |     |--> 'id' : (Info) original packet identifier
           |     |            |--> 'src' --> (IPv6Address) ipv6.src
           |     |            |--> 'dst' --> (IPv6Address) ipv6.dst
           |     |            |--> 'id' --> (int) ipv6_frag.id
           |     |            |--> 'proto' --> (TransType) ipv6_frag.next
           |     |--> 'index' : (tuple) packet numbers
           |     |               |--> (int) original packet range number
           |     |--> 'header' : (bytes) header before IPv6-Frag
           |     |--> 'payload' : (tuple) partially reassembled IPv6 payload
           |     |                 |--> (bytes) IPv6 payload fragment
           |     |                 |--> ...
           |     |--> 'packet' : (None)
           |     |--> 'conflict' : (tuple) octet ranges on which two fragments disagreed
           |     |                  |--> (tuple) (first, last), absolute and inclusive
           |     |                  |--> ...
           |--> (Info) data ...

       .. note::

          ``header`` is the fragment's unfragmentable part with one field
          rewritten: the Next Header field of its last header carries the
          Fragment header's Next Header value, as :rfc:`8200#section-4.5`
          requires of a reassembled packet. Without that rewrite the datagram
          would still advertise a Fragment header (``44``) on a datagram that is
          no longer a fragment. The Payload Length field is *not* adjusted, so it
          still describes the first fragment rather than the reassembled
          datagram; use ``len(payload)`` instead.

       .. note::

          ``packet`` is what :func:`~pcapkit.foundation.analysis.ip.ip_datagram`
          parses ``payload`` to, given the stops and context the extraction's
          engine parses its frames with (:issue:`2933`), unless
          ``__protocol_type__`` names another protocol. It is analysed on
          the first read, not when the datagram is submitted. The analysis is a
          second full parse of the
          payload, so running it eagerly would charge every caller for a result
          most never read. Reading the attribute, or any mapping view of it (``datagram['packet']``, ``to_dict()``, ``items()``,
          ``repr()``), runs it and keeps the result; see
          :class:`~pcapkit.foundation.reassembly.data.Deferred`.

       .. note::

          A fragment that overlaps another, other than an exact duplicate,
          abandons its datagram, as :rfc:`8200#section-4.5` has a receiving
          node do, rather than overwriting the octets it overlaps as IPv4's
          :rfc:`791` procedure does. The datagram is reported as
          :attr:`Completion.OVERLAP <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`,
          its ``payload`` the fragments merged before the overlapping one, and
          ``conflict`` where that fragment disagreed with them -- empty if it
          repeated their octets. So a
          :attr:`~pcapkit.foundation.reassembly.data.Completion.COMPLETE`
          IPv6 datagram never carries a conflict. An exact duplicate, with the
          same offset, length, **M** flag and data, is dropped as the RFC
          permits, its frame number kept in ``index``. A later fragment of an
          abandoned datagram opens a new buffer (:issue:`2547`).

   reasm.ipv6.buffer
       Data structure for internal buffering when performing reassembly algorithms
       (:attr:`IPv6._buffer <pcapkit.foundation.reassembly.reassembly.Reassembly._buffer>`)
       is as follows:

       .. code-block:: text

          (dict) buffer --> memory buffer for reassembly
           |--> (tuple) BUFID : (dict)
           |     |--> ipv6.src       |
           |     |--> ipv6.dst       |
           |     |--> ipv6_frag.id   |
           |     |--> ipv6_frag.next |
           |                         |--> 'TDL' : (int) total data length
           |                         |--> 'RCVBT' : (bytearray) fragment received bit table
           |                         |               |--> (bytes) b'\\x00' -> not received
           |                         |               |--> (bytes) b'\\x01' -> received
           |                         |               |--> (bytes) ...
           |                         |--> 'index' : (list) list of reassembled packets
           |                         |               |--> (int) packet range number
           |                         |--> 'header' : (bytes) header buffer
           |                         |--> 'datagram' : (bytearray) data buffer, holes set to b'\\x00'
           |                         |--> 'timestamp' : (float) capture timestamp of the
           |                         |                          first-arriving fragment
           |                         |--> 'conflict' : (list) octet ranges on which an arriving
           |                         |                  fragment disagreed with bytes already in
           |                         |                  'datagram'
           |                         |                  |--> (tuple) (first, last), absolute and
           |                         |                               inclusive
           |                         |                  |--> ...
           |                         |--> 'extent' : (list) merged fragments, sorted and disjoint
           |                         |                |--> (tuple) (start, stop, mf), stop exclusive
           |                         |                |--> ...
           |                         |--> 'fragment' : (list) always empty: IPv6 lines up no fragments
           |--> (tuple) BUFID ...

       .. note::

          ``conflict`` is only ever appended to, and is checked against
          ``datagram`` and ``RCVBT`` *before* an arriving fragment's own write
          and bookkeeping touch them -- see
          :meth:`IP._detect_conflicts <pcapkit.foundation.reassembly.ip.reassembly.IP._detect_conflicts>`.
          ``RCVBT`` records receipt in 8-octet blocks, which is coarser than
          the octet a conflict needs; ``TDL`` is what recovers the exact
          extent for the one block marked received that can be partially real
          -- the final fragment's own tail -- so a conflict here is never wider
          than the octets that genuinely disagreed, even inside that block.
          Any other partial last block -- a non-final, truncated or clipped
          fragment's -- is left unmarked (:issue:`1567`), and its octets are
          not compared: a later fragment that overwrites them records no
          conflict (:issue:`1585`).
