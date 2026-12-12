=================
3rd-Party Support
=================

The adapters below are best effort (:issue:`1687`): protocol rules belong in the
default engine only, so they need not match the :doc:`builtin` adapters one to
one, and the same capture can reassemble or trace differently from one engine to
the next. :ref:`engine-gaps` tabulates the gaps.

Each reassembly or flow tracing adapter returns the data its
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` for a frame it
cannot use, except where a note below says it raises.

Scapy Tools
===========

.. module:: pcapkit.toolkit.scapy

:mod:`pcapkit.toolkit.scapy` contains the adapters for the `Scapy`_ engine.

.. warning::

   This module requires `Scapy`_ to be installed.

.. autofunction:: pcapkit.toolkit.scapy.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.scapy.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.scapy.tcp_reassembly

.. autofunction:: pcapkit.toolkit.scapy.sctp_reassembly

.. autofunction:: pcapkit.toolkit.scapy.tls_reassembly

.. autofunction:: pcapkit.toolkit.scapy.tcp_traceflow

.. autofunction:: pcapkit.toolkit.scapy.udp_traceflow

.. autofunction:: pcapkit.toolkit.scapy.ip_traceflow

.. autofunction:: pcapkit.toolkit.scapy.sctp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.scapy.packet2chain

.. autofunction:: pcapkit.toolkit.scapy.packet2dict

.. autofunction:: pcapkit.toolkit.scapy.packet2frame

.. autofunction:: pcapkit.toolkit.scapy.attach_resolution

.. autofunction:: pcapkit.toolkit.scapy.attach_linktype

.. autofunction:: pcapkit.toolkit.scapy._frame

.. autofunction:: pcapkit.toolkit.scapy._within_datagrams

.. autofunction:: pcapkit.toolkit.scapy._fragment

.. autofunction:: pcapkit.toolkit.scapy._fragment_header

.. autofunction:: pcapkit.toolkit.scapy._tcp_carrier

.. autofunction:: pcapkit.toolkit.scapy._tcp_segment

.. autofunction:: pcapkit.toolkit.scapy._tcp_behind_extension_headers

.. autofunction:: pcapkit.toolkit.scapy._carrier

.. autofunction:: pcapkit.toolkit.scapy._sctp_chunks

.. autofunction:: pcapkit.toolkit.scapy._sctp_fragment

.. autofunction:: pcapkit.toolkit.scapy._linktype

DPKT Tools
==========

.. module:: pcapkit.toolkit.dpkt

:mod:`pcapkit.toolkit.dpkt` contains the adapters for the `DPKT`_ engine.

.. autofunction:: pcapkit.toolkit.dpkt.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.dpkt.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.dpkt.tcp_reassembly

.. autofunction:: pcapkit.toolkit.dpkt.sctp_reassembly

.. autofunction:: pcapkit.toolkit.dpkt.tls_reassembly

.. autofunction:: pcapkit.toolkit.dpkt.tcp_traceflow

.. autofunction:: pcapkit.toolkit.dpkt.udp_traceflow

.. autofunction:: pcapkit.toolkit.dpkt.ip_traceflow

.. autofunction:: pcapkit.toolkit.dpkt.sctp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.dpkt.attach_timestamp

.. autofunction:: pcapkit.toolkit.dpkt.packet2timestamp

.. autofunction:: pcapkit.toolkit.dpkt.attach_buffer

.. autofunction:: pcapkit.toolkit.dpkt.packet2bytes

.. autofunction:: pcapkit.toolkit.dpkt.packet2frame

.. autofunction:: pcapkit.toolkit.dpkt.ipv6_hdr_len

.. autofunction:: pcapkit.toolkit.dpkt.packet2chain

.. autofunction:: pcapkit.toolkit.dpkt.packet2dict

.. autofunction:: pcapkit.toolkit.dpkt._capture_time

.. autofunction:: pcapkit.toolkit.dpkt._fragment

.. autofunction:: pcapkit.toolkit.dpkt._sctp_carrier

.. autofunction:: pcapkit.toolkit.dpkt._sctp_chunks

.. autofunction:: pcapkit.toolkit.dpkt._sctp_fragment

Auxiliary Data
--------------

.. autoclass:: pcapkit.toolkit.dpkt.RecordTimestamp
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.toolkit.dpkt.Timestamp
   :show-inheritance:

.. autoclass:: pcapkit.toolkit.dpkt.DecimalTimestamp
   :show-inheritance:

PyShark Tools
=============

.. module:: pcapkit.toolkit.pyshark

:mod:`pcapkit.toolkit.pyshark` contains the adapters for the `PyShark`_ engine.

.. note::

   `PyShark`_ reports dissected fields, not the octets a reassembler buffers, so
   this module has a flow tracing adapter only.

.. autofunction:: pcapkit.toolkit.pyshark.tcp_traceflow

.. autofunction:: pcapkit.toolkit.pyshark.udp_traceflow

.. autofunction:: pcapkit.toolkit.pyshark.ip_traceflow

.. autofunction:: pcapkit.toolkit.pyshark.sctp_traceflow

.. autodata:: pcapkit.toolkit.pyshark.ENCAP_TYPE_TO_LINKTYPE
   :no-value:

.. autodata:: pcapkit.toolkit.pyshark.FILTER_NAME_TO_LINKTYPE
   :no-value:

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pyshark.packet2dict

.. autofunction:: pcapkit.toolkit.pyshark.packet2timestamp

.. autofunction:: pcapkit.toolkit.pyshark._carrier

.. autofunction:: pcapkit.toolkit.pyshark._has_fixed_header

.. autofunction:: pcapkit.toolkit.pyshark._has_addresses

.. autofunction:: pcapkit.toolkit.pyshark._values

.. autodata:: pcapkit.toolkit.pyshark._SCTP_FIELDS

.. autodata:: pcapkit.toolkit.pyshark._ENCAP_TYPE_MOVED

.. autofunction:: pcapkit.toolkit.pyshark._tshark_version

.. autofunction:: pcapkit.toolkit.pyshark._encap_linktype

.. autofunction:: pcapkit.toolkit.pyshark._linktype

PyPCAP Tools
============

.. module:: pcapkit.toolkit.pypcap

:mod:`pcapkit.toolkit.pypcap` contains the adapters for the `PyPCAP`_ engine.

.. note::

   `PyPCAP`_ performs no protocol dissection, so the reassembly and flow tracing
   adapters below exist only to raise an explanatory
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` rather than an
   :exc:`ImportError`.

.. autofunction:: pcapkit.toolkit.pypcap.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.pypcap.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.pypcap.tcp_reassembly

.. autofunction:: pcapkit.toolkit.pypcap.tcp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pypcap.packet2chain

.. autofunction:: pcapkit.toolkit.pypcap.packet2dict

pcap-ct Tools
=============

.. module:: pcapkit.toolkit.pcap_ct

:mod:`pcapkit.toolkit.pcap_ct` contains the adapters for the `pcap-ct`_ engine.

.. note::

   `pcap-ct`_ is an independent reimplementation of the `PyPCAP`_ interface, so
   this module is a sibling of :mod:`pcapkit.toolkit.pypcap` rather than an
   alias of it: a change made for one engine cannot quietly alter the other.

   Like `PyPCAP`_ it performs no protocol dissection, so the reassembly and flow
   tracing adapters below exist only to raise an explanatory
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` rather than an
   :exc:`ImportError`.

.. autofunction:: pcapkit.toolkit.pcap_ct.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.pcap_ct.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.pcap_ct.tcp_reassembly

.. autofunction:: pcapkit.toolkit.pcap_ct.tcp_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pcap_ct.packet2chain

.. autofunction:: pcapkit.toolkit.pcap_ct.packet2dict

PyPCAPFile Tools
================

.. module:: pcapkit.toolkit.pypcapfile

:mod:`pcapkit.toolkit.pypcapfile` contains the adapters for the `PyPCAPFile`_ engine.

.. note::

   `PyPCAPFile`_ has no IPv6 decoder, so :func:`~pcapkit.toolkit.pypcapfile.ipv6_reassembly`
   raises :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` rather than returning
   :data:`None` -- which would be indistinguishable from "this frame carries no
   IPv6 fragment".

   TCP over IPv6 is therefore left out of
   :func:`~pcapkit.toolkit.pypcapfile.tcp_reassembly`,
   :func:`~pcapkit.toolkit.pypcapfile.tls_reassembly` and
   :func:`~pcapkit.toolkit.pypcapfile.tcp_traceflow`, with an
   :class:`~pcapkit.utilities.warnings.AttributeWarning` once per capture when
   the IPv6 packet is straight over Ethernet. `PyPCAPFile`_ decodes no link
   layer but Ethernet, and no VLAN tag or tunnel, so a frame of any other link
   type is left undecoded, with the engine's own warning, and TCP behind a VLAN
   tag, in a tunnel or behind an extension header (an IPv6 one, or AH in IPv4)
   is left out without one.

.. autofunction:: pcapkit.toolkit.pypcapfile.ipv4_reassembly

.. autofunction:: pcapkit.toolkit.pypcapfile.ipv6_reassembly

.. autofunction:: pcapkit.toolkit.pypcapfile.tcp_reassembly

.. autofunction:: pcapkit.toolkit.pypcapfile.tls_reassembly

.. autofunction:: pcapkit.toolkit.pypcapfile.tcp_traceflow

.. autofunction:: pcapkit.toolkit.pypcapfile.udp_traceflow

.. autofunction:: pcapkit.toolkit.pypcapfile.ip_traceflow

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.toolkit.pypcapfile.packet2timestamp

.. autofunction:: pcapkit.toolkit.pypcapfile.ipv4_header

.. autofunction:: pcapkit.toolkit.pypcapfile.packet2chain

.. autofunction:: pcapkit.toolkit.pypcapfile.packet2dict

Internal Definitions
--------------------

.. autodata:: pcapkit.toolkit.pypcapfile.IPV4_FLAG_DF

.. autodata:: pcapkit.toolkit.pypcapfile.IPV4_FLAG_MF

.. autodata:: pcapkit.toolkit.pypcapfile.IPV4_EXTENSION_HEADERS
   :no-value:

.. autofunction:: pcapkit.toolkit.pypcapfile._walk_extension_headers

.. autofunction:: pcapkit.toolkit.pypcapfile._default_extension_header

.. autofunction:: pcapkit.toolkit.pypcapfile._default_accepts

.. autofunction:: pcapkit.toolkit.pypcapfile._network

.. autofunction:: pcapkit.toolkit.pypcapfile._transport

.. autofunction:: pcapkit.toolkit.pypcapfile._ipv6_carries_tcp

.. autofunction:: pcapkit.toolkit.pypcapfile._is_raw

.. autofunction:: pcapkit.toolkit.pypcapfile._maybe_unhex
