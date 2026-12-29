NNTP - Network News Transfer Protocol
=====================================

.. module:: pcapkit.protocols.application.nntp
.. module:: pcapkit.protocols.application.nntp.protocol

:mod:`pcapkit.protocols.application.nntp.protocol` contains
:class:`~pcapkit.protocols.application.nntp.protocol.NNTP`, which implements an
extractor for the Network News Transfer Protocol (NNTP) [:rfc:`3977`] at TCP
port 119, with its STARTTLS [:rfc:`4642`, :rfc:`8143`], AUTHINFO [:rfc:`4643`],
STREAMING [:rfc:`4644`], LIST [:rfc:`6048`] and COMPRESS [:rfc:`8054`]
extensions. Its lines are read through :mod:`pcapkit.utilities.lines`.

.. versionadded:: 1.12.0

.. autoclass:: pcapkit.protocols.application.nntp.protocol.NNTP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-nntp:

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
   * - NNTP, :class:`~pcapkit.protocols.application.nntp.protocol.NNTP`
     - unset
     - an initial response line or a command line of more than 512 octets, an
       argument of more than 497 (:rfc:`3977#section-3.1`), text or an
       argument outside its grammar (:rfc:`3977#section-9`), and a line of a
       block holding a NUL, CR or LF (:rfc:`3977#section-3.1.1`) warn on a
       parse and are refused on a construction
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_nntp`` checks none of
       them (:file:`dissectors/packet-nntp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no NNTP dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no NNTP layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.nntp.protocol.Type
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.nntp.schema

.. autoclass:: pcapkit.protocols.application.nntp.schema.NNTP
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.nntp.data

.. autoclass:: pcapkit.protocols.application.nntp.data.NNTP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.nntp.data.Response
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.nntp.data.Command
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.nntp.data.Block
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.nntp.const

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_COMMAND
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_ARGUMENT
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_TOKEN
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_COMMAND_MAX

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_ARGUMENT_MAX

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_BASE_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_OCTET_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_DATASTREAM_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_RESPONSE
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_TEXT
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_RESPONSE_MAX

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_LONG_RESPONSES
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_MULTILINE
   :no-value:

.. autodata:: pcapkit.protocols.application.nntp.const.NNTP_ARGUMENTS
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.nntp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.nntp.mimic.MIMIC_RULES
   :no-value:

