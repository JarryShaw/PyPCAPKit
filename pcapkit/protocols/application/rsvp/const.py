# -*- coding: utf-8 -*-
"""constants for RSVP protocol

.. versionadded:: 1.13.0

"""

__all__ = ['RSVP_VERSION', 'RSVP_HEADER_LENGTH', 'RSVP_OBJECT_HEADER_LENGTH']

#: Version of RSVP the common header carries (:rfc:`2205#section-3.1.1`).
RSVP_VERSION = 1
#: Octets of the common header (:rfc:`2205#section-3.1.1`).
RSVP_HEADER_LENGTH = 8
#: Octets of an object header, the Length, Class-Num and C-Type (:rfc:`2205#section-3.1.2`).
RSVP_OBJECT_HEADER_LENGTH = 4
