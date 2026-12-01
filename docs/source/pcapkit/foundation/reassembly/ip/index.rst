======================
IP Datagram Reassembly
======================

The algorithm below follows the IP reassembly procedure of :rfc:`791`, using
``RCVBT`` (fragment received bit table). :rfc:`815` explains an alternative
that replaces ``RCVBT``; it is not used here.

.. toctree::
   :maxdepth: 2

   ip
   ipv4
   ipv6

Algorithm
=========

.. seealso::

   The algorithm is described in :rfc:`791`.

+-----------+-----------------------------+
| Acronym   | Description                 |
+===========+=============================+
| ``FO``    | Fragment Offset             |
+-----------+-----------------------------+
| ``IHL``   | Internet Header Length      |
+-----------+-----------------------------+
| ``MF``    | More Fragments Flag         |
+-----------+-----------------------------+
| ``TTL``   | Time To Live                |
+-----------+-----------------------------+
| ``NFB``   | Number of Fragment Blocks   |
+-----------+-----------------------------+
| ``TL``    | Total Length                |
+-----------+-----------------------------+
| ``TDL``   | Total Data Length           |
+-----------+-----------------------------+
| ``BUFID`` | Buffer Identifier           |
+-----------+-----------------------------+
| ``RCVBT`` | Fragment Received Bit Table |
+-----------+-----------------------------+
| ``TLB``   | Timer Lower Bound           |
+-----------+-----------------------------+

.. code-block:: text

   DO {
      BUFID <- source|destination|protocol|identification;

      IF (FO = 0 AND MF = 0) {
         IF (buffer with BUFID is allocated) {
            flush all reassembly for this BUFID;
         }
         Submit datagram to next step;
         DONE.
      }

      IF (no buffer with BUFID is allocated) {
         allocate reassembly resources with BUFID;
         TIMER <- TLB;
         TDL <- 0;
      }

      put data from fragment into data buffer with BUFID
         [from octet FO*8 to octet (TL-(IHL*4))+FO*8];
      set RCVBT bits [from FO to FO+((TL-(IHL*4)+7)/8)];

      IF (MF = 0) {
         TDL <- TL-(IHL*4)+(FO*8)
      }

      IF (FO = 0) {
         put header in header buffer
      }

      IF (TDL # 0 AND all RCVBT bits [from 0 to (TDL+7)/8] are set) {
         TL <- TDL+(IHL*4)
         Submit datagram to next step;
         free all reassembly resources for this BUFID;
         DONE.
      }

      TIMER <- MAX(TIMER,TTL);

   } give up until (next fragment or timer expires);

   timer expires: {
      flush all reassembly with this BUFID;
      DONE.
   }

Because completion frees the buffer (:rfc:`791#section-3.2`), a fragment that
arrives after its datagram has completed opens a new buffer, which is later
reported as a separate incomplete datagram; this is intended (:issue:`1507`).

Departures from the procedure above:

* The timer is not set from ``TLB`` and ``TTL``. A buffer is abandoned a fixed
  timeout after its first-arriving fragment, on the capture's clock -- 60
  seconds by default, per :rfc:`1122#section-3.3.2` for IPv4 and
  :rfc:`8200#section-4.5` for IPv6, and never by default with
  :envvar:`PCAPKIT_MIMIC` at ``wireshark`` or ``scapy`` (:ref:`mimic-mode`).
* A whole IPv4 datagram, fragment offset zero and **MF** clear, is not
  submitted, so the output holds fragmented datagrams only; ruled by the owner
  on :issue:`2961`. It still flushes the buffer its ``BUFID`` names, unless
  :envvar:`PCAPKIT_MIMIC` is ``wireshark`` or ``scapy`` (:issue:`3231`,
  :ref:`mimic-mode`). The adapters hand one over only with **DF** clear, since
  :rfc:`6864#section-4.1` has an atomic datagram's ID ignored, and a fragment
  whatever its **DF** flag.
* An IPv6 atomic fragment, one with fragment offset zero and **M** clear,
  flushes nothing: it is reassembled in isolation and the fragments buffered
  under its ``BUFID`` are kept, per :rfc:`6946#section-4` (:issue:`2270`).
  With :envvar:`PCAPKIT_MIMIC` at ``wireshark`` it is ignored instead, as a
  whole IPv4 datagram is, and at ``scapy`` it joins the buffer its ``BUFID``
  names, as any other fragment does (:ref:`mimic-mode`).
* An IPv6 fragment that overlaps another, other than an exact duplicate,
  abandons its datagram rather than overwriting the octets it overlaps, per
  :rfc:`8200#section-4.5`; the datagram is reported as
  :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP`
  (:issue:`2547`).
* So does an IPv6 fragment after which the datagram would end before octets
  received for it -- one with **M** clear ending before them, or one with
  **M** set reaching past where such a fragment ended it -- as fragments that
  do not fit (:rfc:`8200#section-4.5`). An IPv4 datagram keeps the ``TDL`` the
  procedure above sets, and the octets past it are reported through
  :func:`~pcapkit.utilities.conformance.anomalous`, since :rfc:`791` is silent
  on them (:issue:`3275`).
* With :envvar:`PCAPKIT_MIMIC` at ``wireshark``, no fragment abandons its
  datagram, the first fragment with **MF** clear fixes ``TDL``, an octet
  several fragments hold comes from the one with the lowest offset, the
  earliest of equal ones, and a fragment the capture cut short, holding fewer
  octets than its header declares, stays out of reassembly, as Wireshark's do
  (:issue:`3227`, :issue:`3288`, :ref:`mimic-mode`).
* With :envvar:`PCAPKIT_MIMIC` at ``scapy``, an IPv4 datagram completes only
  at a fragment with **MF** clear, as Scapy's ``_defrag_ip_pkt`` does, and is
  abandoned there as
  :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP` unless its
  fragments, in order of offset, each start where the lengths declared before
  them end; it then holds the octets each fragment holds, joined. An IPv6
  datagram ends at the furthest octet received once a fragment with **M**
  clear has come, as ``defragment6`` never reads **M** (:issue:`3306`,
  :ref:`mimic-mode`).
* ``TDL`` starts at ``-1`` rather than ``0``, so that a datagram carrying no
  data can complete (:issue:`1359`).
* Only the final fragment's partial last ``RCVBT`` block is set. A non-final
  fragment carries a multiple of 8 octets, so one ending mid-block was cut or
  is malformed, and setting its last block would complete the datagram with
  octets nobody sent (:issue:`1567`). For the same reason, a later fragment
  with **MF** clear that moves ``TDL`` clears the block an earlier one set,
  unless a fragment filled it whole (:issue:`3287`).
* Reassembly resources are not allocated whole: the data buffer and ``RCVBT``
  grow with the fragments a buffer holds (:issue:`2957`).
* A datagram longer than the data buffer's largest length, 65,535 octets, is
  never complete (:issue:`1566`).
* Nor is a datagram longer than its length field can declare: 65,535 octets
  with its header, all of which IPv4's Total Length counts and all but the
  fixed 40 octets of which IPv6's Payload Length counts. Linux rejects such a
  datagram too (:issue:`1585`). A fragment with Total Length 0, as TCP
  segmentation offload and BIG TCP leave one, declares no length
  (:issue:`1555`), so a datagram it carries past that bound grows the data
  buffer instead, and only the buffer bounds it.
