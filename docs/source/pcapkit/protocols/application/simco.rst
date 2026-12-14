SIMCO - Simple Middlebox Configuration
======================================

.. module:: pcapkit.protocols.application.simco
.. module:: pcapkit.protocols.application.simco.protocol

:mod:`pcapkit.protocols.application.simco.protocol` contains
:class:`~pcapkit.protocols.application.simco.protocol.SIMCO`, which implements an
extractor for the Simple Middlebox Configuration (SIMCO) protocol, version 3
[:rfc:`4540`], at SCTP payload protocol identifier 15
(draft-kiesel-midcom-simco-sctp). Each layer is one message with its attributes.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.simco.protocol.SIMCO
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-simco:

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
   * - SIMCO, :class:`~pcapkit.protocols.application.simco.protocol.SIMCO`
     - unset
     - a Sub-Type its Basic Type does not define (:rfc:`4540#section-4.2.2` to
       :rfc:`4540#section-4.2.4`), an attribute type :rfc:`4540#section-4.3`
       does not define, an authentication attribute longer than 4096 octets or
       a policy rule owner longer than 255 (:rfc:`4540#section-4.3.2`,
       :rfc:`4540#section-4.3.7`), an enumerated field holding a value its
       attribute does not define (:rfc:`4540#section-4.3.3`,
       :rfc:`4540#section-4.3.8` to :rfc:`4540#section-4.3.10`), a translation
       MB type bit without the NAT bit (:rfc:`4540#section-4.3.3`), a port
       range of zero (:rfc:`4540#section-4.3.8`, :rfc:`4540#section-4.3.9`),
       fewer or more attributes of a type than the message's type holds
       (:rfc:`4540#section-5`; a PER positive reply holds one address tuple or
       two, as a traditional NAT omits the inside one, :rfc:`4540#section-8.3.3`,
       and a PES positive reply three or four, as its inside one is the PER
       reply's, :rfc:`4540#section-8.6`),
       and a PER, a PEA and a PDR request whose address tuples are not an internal
       and an external one, in that order (:rfc:`4540#section-8.3.1`,
       :rfc:`4540#section-8.4.1`, :rfc:`4540#section-8.8.2`), warn on a parse
       and are refused on a construction; a reply's tuples are not
       order-checked, as :rfc:`4540#section-6` checks the type and number of
       attributes alone and a pure firewall reports a request's internal and
       external tuples as a PER reply's outside and inside ones without saying
       their location fields change (:rfc:`4540#section-8.3.2`,
       :rfc:`4540#section-8.4.2`)
   * -
     - ``wireshark``
     - as unset, since Wireshark has no SIMCO dissector
   * -
     - ``dpkt``
     - as unset, since DPKT has no SIMCO dissector: ``Chunk`` keeps a DATA
       chunk's user data as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no SIMCO layer: ``_SCTPChunkDataField.m2i``
       finds no binding for the PPID and reads the user data as ``Raw``
       (:file:`scapy/layers/sctp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.simco.schema

.. autoclass:: pcapkit.protocols.application.simco.schema.SIMCO
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.simco.data

.. autoclass:: pcapkit.protocols.application.simco.data.SIMCO
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.Attribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.VersionAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.OctetsAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.CapabilitiesAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.IntegerAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.AddressTupleAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.PRRParameterSetAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.PERParameterSetAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.simco.data.UnknownAttribute
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.simco.const

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_TLV_LENGTH

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_SUBTYPES
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_ATTRIBUTES
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_INTEGER
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_OCTETS
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_FIXED
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_ADDRESS_LENGTHS
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_FIELDS
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_NAT

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_TRANSLATION

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_COMPOSITION
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_EITHER
   :no-value:

.. autodata:: pcapkit.protocols.application.simco.const.SIMCO_LOCATIONS
   :no-value:
