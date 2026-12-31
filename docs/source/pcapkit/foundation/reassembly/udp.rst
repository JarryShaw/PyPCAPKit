===================
UDP FRAG Reassembly
===================

.. module:: pcapkit.foundation.reassembly.udp
.. module:: pcapkit.foundation.reassembly.udp.reassembly

:mod:`pcapkit.foundation.reassembly.udp.reassembly` contains
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` only, which reconstructs
the original UDP datagram from the fragments its FRAG options carry
(:rfc:`9868#section-11.4`).

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.foundation.reassembly.udp.reassembly.UDP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __protocol_name__
   .. autoattribute:: __protocol_type__
   .. autoattribute:: __timeout__

   .. rubric:: Methods

   .. automethod:: reassembly
   .. automethod:: submit

   .. rubric:: Utilities

   .. automethod:: _conflicts
   .. automethod:: _datagram_from_buffer

Algorithm
=========

.. seealso::

   A FRAG option carries a fragment of the original datagram's user data and
   options, at its Frag. Offset, and the terminal fragment's RDOS gives where the
   original options start (:rfc:`9868#section-11.4`). The RFC measures that offset
   from the original header, yet gives a single fragment an offset of zero.
   :mod:`pcapkit` follows the latter, as ruled on :issue:`4438`: offset zero is the
   first octet after the header, while the RDOS counts from the header.

Each original datagram is a buffer, keyed by the addresses, the ports and the FRAG
Identification. A fragment's data are held at its offset, counted from the first octet
after the original header, as the class's note explains; the terminal fragment sets
where the datagram ends. Once the data held fill it, the datagram is reported
:attr:`~pcapkit.foundation.reassembly.data.Completion.COMPLETE`, behind a rebuilt
header whose Length is the RDOS and whose checksum is zero.

* A fragment overlapping the data held, ending past the known end, following another
  terminal one, or carrying an RDOS outside the datagram abandons it, as
  :rfc:`9868#section-11.4` has a receiver discard it, and the buffer is reported
  :attr:`~pcapkit.foundation.reassembly.data.Completion.OVERLAP`. A terminal fragment
  with such an RDOS arriving first for its datagram is dropped instead.
* An exact duplicate is dropped, as the RFC allows; a non-terminal fragment and a
  terminal one are never duplicates, as their FRAG lengths differ.
* A buffer held for :attr:`~pcapkit.foundation.reassembly.udp.reassembly.UDP.__timeout__`,
  two minutes, is reported
  :attr:`~pcapkit.foundation.reassembly.data.Completion.TIMEOUT`, and one still open at
  the end of the capture
  :attr:`~pcapkit.foundation.reassembly.data.Completion.PARTIAL`.

Under :envvar:`PCAPKIT_MIMIC`, every fragment is ignored, at the ``udp_fragment`` site of
:data:`pcapkit.foundation.reassembly.mimic.MIMIC_RULES`, as the UDP page's row says
(:ref:`mimic-mode-udp`).

The reassembled datagram's options carry no FRAG, so its ``packet`` reads the UNSAFE
options without the warning a datagram outside FRAG draws (:rfc:`9868#section-12`).

Terminology
===========

.. glossary::

   reasm.udp.packet
       Data structure for **UDP FRAG reassembly** (``info`` of
       :meth:`UDP.reassembly <pcapkit.foundation.reassembly.udp.reassembly.UDP.reassembly>`)
       is :class:`~pcapkit.foundation.reassembly.udp.data.Packet` -- the buffer
       identifier, the frame number, the fragment's offset, the terminal fragment's
       RDOS (:data:`None` for another fragment), the fragment data, and the frame's
       timestamp.

   reasm.udp.datagram
       Data structure for **reassembled UDP datagram** (element of
       :attr:`UDP.datagram <pcapkit.foundation.reassembly.reassembly.Reassembly.datagram>`)
       is :class:`~pcapkit.foundation.reassembly.udp.data.Datagram` -- ``completed``,
       the original datagram identifier, the frame numbers that carried it, the
       rebuilt ``header``, the reassembled ``payload`` (a contiguous :obj:`bytes`, or
       -- under ``strict=True`` and an incomplete datagram -- a :obj:`tuple` of the
       runs received), and ``packet``, what
       :func:`~pcapkit.foundation.analysis.udp.udp_datagram` parses the datagram to,
       on first read; :data:`None` under ``strict=True`` for an incomplete datagram.

   reasm.udp.buffer
       Data structure for internal buffering
       (:attr:`UDP._buffer <pcapkit.foundation.reassembly.reassembly.Reassembly._buffer>`)
       is :class:`~pcapkit.foundation.reassembly.udp.data.Buffer` -- the frame numbers
       held, the fragment data by offset, the RDOS, the datagram's end and the terminal
       fragment's offset once it has come, and the timestamp of the first fragment.

Data Models
===========

.. module:: pcapkit.foundation.reassembly.udp.data

.. currentmodule:: pcapkit.foundation.reassembly.udp.reassembly

.. autodata:: pcapkit.foundation.reassembly.udp.data.BufferID

.. autoclass:: pcapkit.foundation.reassembly.udp.data.Packet
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.foundation.reassembly.udp.data.DatagramID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.foundation.reassembly.udp.data.Datagram
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.foundation.reassembly.udp.data.Buffer
   :members:
   :show-inheritance:

Type Variables
==============

.. data:: _AT
   :module: pcapkit.foundation.reassembly.udp.data
   :type: ipaddress.IPv4Address | ipaddress.IPv6Address

   IP address type.
