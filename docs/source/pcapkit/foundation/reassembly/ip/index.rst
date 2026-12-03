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
  :envvar:`PCAPKIT_MIMIC` at ``wireshark`` or ``scapy``
  (:ref:`mimic-mode-reassembly-ip`).
* A whole IPv4 datagram, fragment offset zero and **MF** clear, is not
  submitted, so the output holds fragmented datagrams only; ruled by the owner
  on :issue:`2961`. It still flushes the buffer its ``BUFID`` names, unless
  :envvar:`PCAPKIT_MIMIC` is ``wireshark`` or ``scapy`` (:issue:`3231`,
  :ref:`mimic-mode-reassembly-ip`). The adapters hand one over only with **DF**
  clear, since :rfc:`6864#section-4.1` has an atomic datagram's ID ignored, and
  a fragment whatever its **DF** flag.
* An IPv6 atomic fragment, one with fragment offset zero and **M** clear,
  flushes nothing: it is reassembled in isolation and the fragments buffered
  under its ``BUFID`` are kept, per :rfc:`6946#section-4` (:issue:`2270`).
  With :envvar:`PCAPKIT_MIMIC` at ``wireshark`` it is ignored instead, as a
  whole IPv4 datagram is, and at ``scapy`` it joins the buffer its ``BUFID``
  names, as any other fragment does (:ref:`mimic-mode-reassembly-ip`).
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
* An IPv4 fragment whose Total Length is not 0 but less than ``IHL*4`` declares
  no data, as Total Length counts the header and the data
  (:rfc:`791#section-3.1`), so it stays out of reassembly rather than set
  ``TDL`` before its own offset, and is reported through
  :func:`~pcapkit.utilities.conformance.anomalous`, since :rfc:`791` is silent
  on it. With :envvar:`PCAPKIT_MIMIC` at ``scapy`` it is lined up by that
  length and holds every octet after its header, as ``_defrag_ip_pkt`` takes
  them (:issue:`3353`, :ref:`mimic-mode-reassembly-ip`).
* With :envvar:`PCAPKIT_MIMIC` at ``wireshark``, no fragment abandons its
  datagram, the first fragment with **MF** clear fixes ``TDL``, an octet
  several fragments hold comes from the one with the lowest offset, the
  earliest of equal ones, and a fragment the capture cut short, holding fewer
  octets than its header declares, or one carrying no data, stays out of
  reassembly, as Wireshark's do (:issue:`3227`, :issue:`3288`, :issue:`3356`,
  :ref:`mimic-mode-reassembly-ip`).
* With :envvar:`PCAPKIT_MIMIC` at ``scapy``, an IPv4 datagram completes only
  at a fragment with **MF** clear, as Scapy's ``_defrag_ip_pkt`` does, and is
  abandoned there as
  :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP` unless its
  fragments, in order of offset, each start where the lengths declared before
  them end; it then holds the octets each fragment holds, joined. An IPv6
  datagram ends at the furthest octet received once a fragment with **M**
  clear has come, as ``defragment6`` never reads **M** (:issue:`3306`,
  :ref:`mimic-mode-reassembly-ip`).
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

.. _mimic-mode-reassembly-ip:

Mimic Mode
==========

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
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
   * - IPv4 and IPv6 reassembly, a fragment that carries no data,
       :meth:`IP.reassembly
       <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
     - unset
     - it joins its datagram, adding no octet, and one with **MF** clear ends
       the datagram at its offset, as neither :rfc:`791#section-3.2` nor
       :rfc:`8200#section-4.5` forbids an empty fragment
   * -
     - ``wireshark``
     - it stays out of reassembly, so an empty tail ends no datagram:
       ``dissect_ip_v4`` calls ``fragment_add_check`` only when ``ip_len``
       exceeds ``hlen``, and ``dissect_fraghdr`` only when ``frag_plen``, the
       Payload Length less the headers up to the Fragment header's end, is
       above 0 (:file:`dissectors/packet-ip.c`,
       :file:`dissectors/packet-ipv6.c`). An IPv6 Payload Length of 0 carries
       none: Wireshark presumes no TSO for IPv6 by default, so it reads no
       octet past the fixed header
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing (:file:`dpkt/ip.py`,
       :file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - it joins its datagram, adding no octet: ``_defrag_ip_pkt`` takes
       ``ip.len - (ip.ihl << 2)``, 0, as its length
       (:file:`scapy/layers/inet.py`), and ``defragment6`` appends nothing for
       it (:file:`scapy/layers/inet6.py`). Where the first IPv4 fragment to
       arrive at offset zero is an empty one, ``_defrag_ip_pkt`` rebuilds the
       datagram on its payload class, ``NoPayload``, dropping the octets joined,
       which :mod:`pcapkit` does not follow, as its datagram holds those octets
       for its own analysis to parse rather than a packet Scapy rebuilds
   * - IPv4 reassembly, a fragment whose Total Length is not 0 but less than
       its header length, :meth:`IP.reassembly
       <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
     - unset
     - it stays out of reassembly, and is warned of, as it declares no data:
       Total Length counts the header and the data (:rfc:`791#section-3.1`)
   * -
     - ``wireshark``
     - it stays out of reassembly, and is warned of: ``dissect_ip_v4`` flags
       it ``ei_ip_bogus_ip_length`` and returns before ``fragment_add_check``
       (:file:`dissectors/packet-ip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reassembles nothing: ``IP.unpack`` reads its data
       as empty (:file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - it is lined up by that length less its header length, below zero, and
       holds every octet after its header: ``_defrag_ip_pkt`` takes
       ``ip.len - (ip.ihl << 2)`` as its length, and ``IP.extract_padding``
       keeps no octet after the header as padding when that is below zero
       (:file:`scapy/layers/inet.py`). The DPKT engine's adapter ends such a
       fragment at its header (:issue:`1616`), so there it holds none
