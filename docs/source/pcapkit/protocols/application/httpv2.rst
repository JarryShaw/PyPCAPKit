HTTP/2 - Hypertext Transfer Protocol
====================================

.. module:: pcapkit.protocols.application.httpv2
.. module:: pcapkit.protocols.application.httpv2.protocol

:mod:`pcapkit.protocols.application.httpv2.protocol` contains
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2`
only, which implements an extractor for Hypertext Transfer
Protocol (HTTP/2) [*]_, whose structure is:

======= ========= ===================== ==========================
Octets      Bits        Name                    Description
======= ========= ===================== ==========================
  0           0   ``http.length``             Payload Length
  3          24   ``http.type``               Type
  4          32   ``http.flags``              Flags
  5          40                               Reserved
  5          41   ``http.sid``                Stream Identifier
  9          72   ``http.payload``            Frame Payload
======= ========= ===================== ==========================

Frames in One Segment
---------------------

A whole frame after the first in a TCP segment is dissected as a further
:class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` layer, the previous
frame's payload (:issue:`2536`), as
:class:`~pcapkit.protocols.application.tls.protocol.TLS` chains records: a ``SETTINGS``
frame followed by a ``WINDOW_UPDATE`` reads ``TCP:HTTP/2:HTTP/2``. The
exceptions:

* A whole frame that fails to decode becomes
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together with everything after it,
  with the parser's ``error``.
* A frame the segment ends inside, its header or its payload cut short, stays
  raw, with no error.
* A parse told to stop at HTTP/2 (``protocol='HTTP/2'`` or
  ``layer='Application'``) keeps the rest of the segment raw.
* Each frame is a layer, so :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
  bounds how many are dissected.

.. versionchanged:: 1.5.0

   A frame's Length counts its payload alone, not the 9-octet frame header,
   as :rfc:`9113#section-4.1` defines it, and the payload is read to that
   Length rather than to the end of the buffer (:issue:`1121`,
   :issue:`1243`). A frame rebuilds byte for byte: ``END_STREAM``, undefined
   flag bits, the reserved bits, a zero Pad Length, duplicate SETTINGS
   entries and the payload of an unpadded DATA, HEADERS or PUSH_PROMISE frame
   are kept (:issue:`652`, :issue:`668`, :issue:`1244`, :issue:`1245`,
   :issue:`1246`, :issue:`1247`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.application.httpv2.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2`,
   after its module (:issue:`2529`).

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.httpv2.protocol.HTTPv2
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __frame__
      :no-value:
   .. autoattribute:: __parse_keys__
   .. autoattribute:: _mimic
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: version

   .. rubric:: Methods

   .. automethod:: unpack
   .. automethod:: read
   .. automethod:: make
   .. automethod:: id
   .. automethod:: register_frame

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_http_none
   .. automethod:: _read_http_data
   .. automethod:: _read_http_headers
   .. automethod:: _read_http_priority
   .. automethod:: _read_http_rst_stream
   .. automethod:: _read_http_settings
   .. automethod:: _read_http_push_promise
   .. automethod:: _read_http_ping
   .. automethod:: _read_http_goaway
   .. automethod:: _read_http_window_update
   .. automethod:: _read_http_continuation
   .. automethod:: _make_http_none
   .. automethod:: _make_http_data
   .. automethod:: _make_http_headers
   .. automethod:: _make_http_priority
   .. automethod:: _make_http_rst_stream
   .. automethod:: _make_http_settings
   .. automethod:: _make_http_push_promise
   .. automethod:: _make_http_ping
   .. automethod:: _make_http_goaway
   .. automethod:: _make_http_window_update
   .. automethod:: _make_http_continuation
   .. automethod:: _make_http_sized
   .. automethod:: _make_http_padded
   .. automethod:: _check_size
   .. automethod:: _check_padding
   .. automethod:: _check_dependency

.. _mimic-mode-httpv2:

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

Header Schemas
--------------

.. module:: pcapkit.protocols.application.httpv2.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.application.httpv2``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.application.httpv2.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv2.schema.HTTPv2`,
   after its module (:issue:`2529`).

.. autoclass:: pcapkit.protocols.application.httpv2.schema.HTTPv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.FrameType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.FrameField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.UnassignedFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.DataFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.HeadersFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.PriorityFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.RSTStreamFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.SettingPair
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.SettingsFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.PushPromiseFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.PingFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.GoawayFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.WindowUpdateFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.ContinuationFrame
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.application.httpv2.schema.FrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.StreamID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.StreamDependency
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.schema.WindowSize
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.httpv2.schema.http_frame_selector

Data Models
-----------

.. module:: pcapkit.protocols.application.httpv2.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.application.httpv2``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.application.httpv2.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv2.data.HTTPv2`,
   after its module (:issue:`2529`).

.. autoclass:: pcapkit.protocols.application.httpv2.data.HTTPv2
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.UnassignedFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.DataFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.DataFrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.HeadersFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.HeadersFrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.PriorityFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.RSTStreamFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.SettingsFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.Settings
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.SettingsFrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.PushPromiseFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.PushPromiseFrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.PingFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.PingFrameFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.GoawayFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.WindowUpdateFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.ContinuationFrame
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv2.data.ContinuationFrameFlags
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.httpv2.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.httpv2.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/HTTP/2
