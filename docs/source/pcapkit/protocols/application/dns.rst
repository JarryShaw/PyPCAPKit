DNS - Domain Name System
========================

.. module:: pcapkit.protocols.application.dns
.. module:: pcapkit.protocols.application.dns.protocol

:mod:`pcapkit.protocols.application.dns.protocol` contains
:class:`~pcapkit.protocols.application.dns.protocol.DNS` only, which implements
an extractor for Domain Name System (DNS) messages [:rfc:`1035`], whose header
is:

.. table::

   ====== ===== ================== ===========================================
   Octets Bits  Name               Description
   ====== ===== ================== ===========================================
   0          0 ``dns.length``     Message Length (over TCP only)
   ------ ----- ------------------ -------------------------------------------
   0          0 ``dns.id``         Identifier
   ------ ----- ------------------ -------------------------------------------
   2         16 ``dns.flags``      QR, Opcode, AA, TC, RD, RA, Z, AD, CD, RCODE
   ------ ----- ------------------ -------------------------------------------
   4         32 ``dns.qdcount``    Question Count
   ------ ----- ------------------ -------------------------------------------
   6         48 ``dns.ancount``    Answer Count
   ------ ----- ------------------ -------------------------------------------
   8         64 ``dns.nscount``    Authority Count
   ------ ----- ------------------ -------------------------------------------
   10        80 ``dns.arcount``    Additional Count
   ====== ===== ================== ===========================================

Over TCP, the two-octet length precedes the message, so every offset above
moves two octets on (:rfc:`1035#section-4.2.2`, :rfc:`7766#section-8`).

How a parse reads a message:

.. mermaid::

   flowchart TD
       IN["octets at port 53"] --> GIVEN{"framed= given?"}
       GIVEN -->|yes| READ["read as it says"]
       GIVEN -->|no| WHOLE{"a whole message that fits<br/>behind a length field?"}
       WHOLE -->|no| UNFRAMED["one message, unframed"]
       WHOLE -->|yes| PLAIN{"do the sections the header<br/>counts fit the octets?"}
       PLAIN -->|no| FRAMED["one message, framed"]
       PLAIN -->|yes| EXACT{"does the framed one end<br/>exactly at its length?"}
       EXACT -->|no| UNFRAMED
       EXACT -->|yes| END{"does the plain one stop<br/>short of the end?"}
       END -->|yes| FRAMED
       END -->|no| TIE{"a question in the framed one only,<br/>or a further exact framed message?"}
       TIE -->|yes| FRAMED
       TIE -->|no| UNFRAMED
       FRAMED --> NEXT{"a whole framed message after it?"}
       NEXT -->|yes| CHAIN["a further DNS layer"]
       NEXT -->|no| REST["the rest as Raw"]

.. versionadded:: 1.7.0

.. raw:: html

   <br />

.. autoclass:: pcapkit.protocols.application.dns.protocol.DNS
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __rdata__
      :no-value:
   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: rcode

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_option
   .. automethod:: register_rdata
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __init__
   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_dns_question
   .. automethod:: _make_dns_question
   .. automethod:: _read_dns_record
   .. automethod:: _make_dns_record

   .. automethod:: _read_rdata_unknown
   .. automethod:: _read_rdata_a
   .. automethod:: _read_rdata_ns
   .. automethod:: _read_rdata_cname
   .. automethod:: _read_rdata_soa
   .. automethod:: _read_rdata_ptr
   .. automethod:: _read_rdata_mx
   .. automethod:: _read_rdata_txt
   .. automethod:: _read_rdata_aaaa
   .. automethod:: _read_rdata_srv
   .. automethod:: _read_rdata_caa
   .. automethod:: _read_opt_unknown
   .. automethod:: _read_opt_client_subnet
   .. automethod:: _read_opt_cookie
   .. automethod:: _read_opt_tcp_keepalive
   .. automethod:: _read_opt_extended_error
   .. automethod:: _make_rdata_unknown
   .. automethod:: _make_rdata_a
   .. automethod:: _make_rdata_ns
   .. automethod:: _make_rdata_cname
   .. automethod:: _make_rdata_soa
   .. automethod:: _make_rdata_ptr
   .. automethod:: _make_rdata_mx
   .. automethod:: _make_rdata_txt
   .. automethod:: _make_rdata_aaaa
   .. automethod:: _make_rdata_srv
   .. automethod:: _make_rdata_caa
   .. automethod:: _make_opt_unknown
   .. automethod:: _make_opt_client_subnet
   .. automethod:: _make_opt_cookie
   .. automethod:: _make_opt_tcp_keepalive
   .. automethod:: _make_opt_extended_error

   .. automethod:: _read_dns_name
   .. automethod:: _read_rdata_name
   .. automethod:: _make_dns_name
   .. automethod:: _check_dns_name
   .. automethod:: _read_dns_opt
   .. automethod:: _make_dns_opt
   .. automethod:: _read_dns_options
   .. automethod:: _make_dns_options
   .. automethod:: _import_next_layer
   .. automethod:: _import_next_message

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.dns.protocol._opens_whole_message
.. autofunction:: pcapkit.protocols.application.dns.protocol._sections_end
.. autofunction:: pcapkit.protocols.application.dns.protocol._frames_message

.. _mimic-mode-dns:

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
   * - DNS, a domain name over 255 octets, :meth:`DNS._check_dns_name
       <pcapkit.protocols.application.dns.protocol.DNS._check_dns_name>`
     - unset
     - it is read on and warned of, and refused on construction, the labels
       its compression pointers lead to counted (:rfc:`1035#section-2.3.4`,
       :rfc:`1035#section-4.1.4`)
   * -
     - ``wireshark``
     - it is read and built silently, its
       :attr:`~pcapkit.protocols.application.dns.data.Name.name` :obj:`None`.
       ``expand_dns_name`` follows each pointer and stops writing a name's
       text once it fills ``MAX_DNAME_LEN``, naming it ``<Name too long>``,
       with no expert info: for plain labels, a name over 255 octets
       (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - one of 256 octets is read and built silently, and a longer one is
       refused, as ``unpack_name`` follows each pointer and raises once the
       labels and their length octets pass 255, the root's octet uncounted
       (:file:`dpkt/dns.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``dns_get_str`` and ``dns_encode``
       check no length (:file:`scapy/layers/dns.py`)
   * - DNS, a domain name with a compression pointer to no prior offset,
       :meth:`DNS._check_dns_name
       <pcapkit.protocols.application.dns.protocol.DNS._check_dns_name>`
     - unset
     - it is read on and warned of, once per name, and refused on
       construction, each pointer it follows held to a prior occurrence,
       those its pointers lead to included (:rfc:`1035#section-4.1.4`)
   * -
     - ``wireshark``
     - it is read and built silently. ``expand_dns_name`` follows such a
       pointer with no expert info, but takes one to 4 octets past its own
       first octet as looping, follows it no further and names the name
       ``<Name contains a pointer that loops>``, so that name's
       :attr:`~pcapkit.protocols.application.dns.data.Name.name` is
       :obj:`None` and its labels are those before the pointer
       (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - it is refused, as ``unpack_name`` raises at a pointer at or past the
       start of the labels it ends (:file:`dpkt/dns.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``dns_get_str`` follows any pointer
       it has not followed yet (:file:`scapy/layers/dns.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.dns.schema

.. autoclass:: pcapkit.protocols.application.dns.schema.DNS
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.application.dns.schema.Flags
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

:func:`~pcapkit.protocols.application.dns.schema.compress_name` and
:func:`~pcapkit.protocols.application.dns.schema.record_name` lay a message's names
out for the codec of :mod:`pcapkit.corekit.schema.domain_name`.

.. versionremoved:: 1.9.0

   ``pcapkit.protocols.application.dns.schema.read_name``,
   ``pcapkit.protocols.application.dns.schema.make_name``,
   ``pcapkit.protocols.application.dns.schema.name_to_text`` and
   ``pcapkit.protocols.application.dns.schema.text_to_labels``, now in
   :mod:`pcapkit.corekit.schema.domain_name` (:issue:`2934`).

.. autofunction:: pcapkit.protocols.application.dns.schema.compress_name
.. autofunction:: pcapkit.protocols.application.dns.schema.record_name
.. autofunction:: pcapkit.protocols.application.dns.schema.dns_body_length

Data Models
-----------

.. module:: pcapkit.protocols.application.dns.data

.. autoclass:: pcapkit.protocols.application.dns.data.DNS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.Name
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.Question
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.ResourceRecord
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.OPT
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.Option
   :members:
   :show-inheritance:

RDATA
~~~~~

.. autoclass:: pcapkit.protocols.application.dns.data.RData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.A
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.NS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.CNAME
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.SOA
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.PTR
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.MX
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.TXT
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.AAAA
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.SRV
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.CAA
   :members:
   :show-inheritance:

EDNS(0) Options
~~~~~~~~~~~~~~~

.. autoclass:: pcapkit.protocols.application.dns.data.OptionData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.ClientSubnet
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.Cookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.TCPKeepalive
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dns.data.ExtendedError
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.dns.const

.. versionremoved:: 1.9.0

   ``pcapkit.protocols.application.dns.const.POINTER_LIMIT``, now
   :data:`pcapkit.corekit.const.domain_name.POINTER_LIMIT` (:issue:`2934`).

.. autodata:: pcapkit.protocols.application.dns.const.HEADER_LENGTH
