POP3 - Post Office Protocol - Version 3
=======================================

.. module:: pcapkit.protocols.application.pop3
.. module:: pcapkit.protocols.application.pop3.protocol

:mod:`pcapkit.protocols.application.pop3.protocol` contains
:class:`~pcapkit.protocols.application.pop3.protocol.POP3`, which implements an
extractor for the Post Office Protocol - Version 3 (POP3) [:rfc:`1939`] at TCP
port 110, with its extension mechanism [:rfc:`2449`]. Its lines are read
through :mod:`pcapkit.utilities.lines`, which FTP and SMTP share.

.. versionadded:: 1.10.0

.. autoclass:: pcapkit.protocols.application.pop3.protocol.POP3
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

.. _mimic-mode-pop3:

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
   * - POP3, :class:`~pcapkit.protocols.application.pop3.protocol.POP3`
     - unset
     - a status line of more than 512 octets or a command line of more than
       255 (:rfc:`2449#section-4`), text or a parameter not in its encoding
       (:rfc:`1939#section-3`, :rfc:`6856#section-2`), and a challenge that is
       not Base64 (:rfc:`5034#section-4`) warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_pop`` checks none of
       them (:file:`dissectors/packet-pop.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no POP3 dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no POP3 layer: ``Packet.guess_payload_class``
       finds no binding for its port and reads the payload as ``Raw``
       (:file:`scapy/packet.py`)

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.pop3.protocol.Type
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.pop3.protocol.Status
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.pop3.schema

.. autoclass:: pcapkit.protocols.application.pop3.schema.POP3
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.pop3.data

.. autoclass:: pcapkit.protocols.application.pop3.data.POP3
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.pop3.data.Command
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.pop3.data.Response
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.pop3.data.Challenge
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.pop3.data.Tail
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.pop3.const

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_COMMAND
   :no-value:

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_COMMAND_MAX

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_UTF8_COMMANDS
   :no-value:

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_STATUS
   :no-value:

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_STATUS_MAX

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_RESP_CODE
   :no-value:

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_CHALLENGE
   :no-value:

.. autodata:: pcapkit.protocols.application.pop3.const.POP3_BASE64
   :no-value:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.pop3.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.pop3.mimic.MIMIC_RULES
   :no-value:

