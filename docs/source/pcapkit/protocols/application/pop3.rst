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

   .. rubric:: Data Models

   .. automethod:: __index__

   .. rubric:: Utilities

   .. automethod:: _make_data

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
