NTPMessage - Network Time Protocol
==================================

.. module:: pcapkit.protocols.application.ntp_message
.. module:: pcapkit.protocols.application.ntp_message.protocol

:mod:`pcapkit.protocols.application.ntp_message.protocol` holds
:class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`, the
extractor for the NTP messages of NTPv2 [:rfc:`1119`], NTPv3 [:rfc:`1305`] and
NTPv4 [:rfc:`5905`], with their extension fields [:rfc:`7822`], of every Mode but
6 and 7, a member of the :mod:`~pcapkit.protocols.application.ntp.protocol` family.
Its :attr:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage.alias`
names the version read, as ``NTPv4``. Its sites under :envvar:`PCAPKIT_MIMIC` are in
the family's :ref:`Mimic Mode <mimic-mode-ntp>` table.

.. versionadded:: 1.11.0

.. autoclass:: pcapkit.protocols.application.ntp_message.protocol.NTPMessage
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: read
   .. automethod:: make

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ntp_message.schema

.. autoclass:: pcapkit.protocols.application.ntp_message.schema.NTPMessage
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.application.ntp_message.data

.. autoclass:: pcapkit.protocols.application.ntp_message.data.NTPMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ntp_message.data.ExtensionField
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ntp_message.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ntp_message.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.ntp_message.mimic.NTP_WIRESHARK_MAC_MIN

.. autodata:: pcapkit.protocols.application.ntp_message.mimic.NTP_SCAPY_DIGESTS

.. autodata:: pcapkit.protocols.application.ntp_message.mimic.NTP_SCAPY_MAC

.. autofunction:: pcapkit.protocols.application.ntp_message.mimic._split_wireshark
.. autofunction:: pcapkit.protocols.application.ntp_message.mimic._scapy_reads_mac
.. autofunction:: pcapkit.protocols.application.ntp_message.mimic._split_scapy
