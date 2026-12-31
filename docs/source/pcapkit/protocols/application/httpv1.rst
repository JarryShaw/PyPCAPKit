HTTP/1.* - Hypertext Transfer Protocol
======================================

.. module:: pcapkit.protocols.application.httpv1
.. module:: pcapkit.protocols.application.httpv1.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.application.httpv1.Type``, with no alias: it is in this module,
   and :mod:`pcapkit.protocols.application.httpv1` exports the protocol class alone
   (:issue:`2534`).

:mod:`pcapkit.protocols.application.httpv1.protocol` contains
:class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`,
which implements an extractor for Hypertext Transfer
Protocol (HTTP/1.*) [*]_, and its
:class:`~pcapkit.protocols.application.httpv1.protocol.Type` enumeration. The
structure of an HTTP/1.* message is:

.. code-block:: text

   METHOD URL HTTP/VERSION\r\n :==: REQUEST LINE
   <key> : <value>\r\n         :==: REQUEST HEADER
   ............  (Ellipsis)    :==: REQUEST HEADER
   \r\n                        :==: REQUEST SEPARATOR
   <body>                      :==: REQUEST BODY (optional)

   HTTP/VERSION CODE DESP \r\n :==: RESPONSE LINE
   <key> : <value>\r\n         :==: RESPONSE HEADER
   ............  (Ellipsis)    :==: RESPONSE HEADER
   \r\n                        :==: RESPONSE SEPARATOR
   <body>                      :==: RESPONSE BODY (optional)

.. versionchanged:: 1.5.0

   A message rebuilds byte for byte: the whitespace of the start line and
   header lines, and octets in them that are not UTF-8, are kept as captured
   rather than normalised or re-encoded (:issue:`1241`, :issue:`1302`,
   :issue:`1333`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.application.httpv1.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`,
   after its module (:issue:`2529`).

.. autoclass:: pcapkit.protocols.application.httpv1.protocol.HTTPv1
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: _mimic
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: alias
   .. autoproperty:: version

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: id

   .. rubric:: Utilities

   .. automethod:: _read_http_header
   .. automethod:: _read_http_body
   .. automethod:: _check_field_line
   .. automethod:: _make_data

.. _mimic-mode-httpv1:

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

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.httpv1.protocol.Type
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.httpv1.schema

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.application.httpv1``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.application.httpv1.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv1.schema.HTTPv1`,
   after its module (:issue:`2529`).

.. autoclass:: pcapkit.protocols.application.httpv1.schema.HTTPv1
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.httpv1.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.application.httpv1``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.application.httpv1.HTTP``, with no alias. The
   class is renamed :class:`~pcapkit.protocols.application.httpv1.data.HTTPv1`,
   after its module (:issue:`2529`).

.. autoclass:: pcapkit.protocols.application.httpv1.data.HTTPv1
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv1.data.Header
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv1.data.RequestHeader
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.httpv1.data.ResponseHeader
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.httpv1.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.httpv1.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Hypertext_Transfer_Protocol
