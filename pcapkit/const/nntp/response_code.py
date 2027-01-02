# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NNTP Response Code
========================

.. module:: pcapkit.const.nntp.response_code

This module contains the constant enumeration for **NNTP Response Code**,
which is automatically generated from :class:`pcapkit.vendor.nntp.response_code.ResponseCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ResponseCode']


class ResponseCode(EnumRegistry, IntEnum):
    """[ResponseCode] NNTP Response Code"""

    #: Help text follows [:rfc:`3977#appendix-C`]
    CODE_100 = 100

    #: Capabilities list follows [:rfc:`3977#appendix-C`]
    CODE_101 = 101

    #: Server date and time [:rfc:`3977#appendix-C`]
    CODE_111 = 111

    #: Service available, posting allowed [:rfc:`3977#appendix-C`]
    CODE_200 = 200

    #: Service available, posting prohibited [:rfc:`3977#appendix-C`]
    CODE_201 = 201

    #: Streaming permitted [:rfc:`4644#section-4`]
    CODE_203 = 203

    #: Connection closing [:rfc:`3977#appendix-C`]
    CODE_205 = 205

    #: Compression layer activated [:rfc:`8054#section-6`]
    CODE_206 = 206

    #: Group selected, or article numbers follow [:rfc:`3977#appendix-C`]
    CODE_211 = 211

    #: Information follows [:rfc:`3977#appendix-C`]
    CODE_215 = 215

    #: Article follows [:rfc:`3977#appendix-C`]
    CODE_220 = 220

    #: Article headers follow [:rfc:`3977#appendix-C`]
    CODE_221 = 221

    #: Article body follows [:rfc:`3977#appendix-C`]
    CODE_222 = 222

    #: Article exists and selected [:rfc:`3977#appendix-C`]
    CODE_223 = 223

    #: Overview information follows [:rfc:`3977#appendix-C`]
    CODE_224 = 224

    #: Headers follow [:rfc:`3977#appendix-C`]
    CODE_225 = 225

    #: List of new articles follows [:rfc:`3977#appendix-C`]
    CODE_230 = 230

    #: List of new newsgroups follows [:rfc:`3977#appendix-C`]
    CODE_231 = 231

    #: Article transferred OK [:rfc:`3977#appendix-C`]
    CODE_235 = 235

    #: Send article to be transferred [:rfc:`4644#section-4`]
    CODE_238 = 238

    #: Article transferred OK [:rfc:`4644#section-4`]
    CODE_239 = 239

    #: Article received OK [:rfc:`3977#appendix-C`]
    CODE_240 = 240

    #: Authentication accepted [:rfc:`4643#section-4`]
    CODE_281 = 281

    #: Authentication accepted (with success data) [:rfc:`4643#section-4`]
    CODE_283 = 283

    #: Send article to be transferred [:rfc:`3977#appendix-C`]
    CODE_335 = 335

    #: Send article to be posted [:rfc:`3977#appendix-C`]
    CODE_340 = 340

    #: Password required via AUTHINFO PASS command [:rfc:`4643#section-4`]
    CODE_381 = 381

    #: Continue with TLS negotiation [:rfc:`4642#section-4`]
    CODE_382 = 382

    #: Continue with SASL exchange [:rfc:`4643#section-4`]
    CODE_383 = 383

    #: Service not available or no longer available [:rfc:`3977#appendix-C`]
    CODE_400 = 400

    #: The server is in the wrong mode [:rfc:`3977#appendix-C`]
    CODE_401 = 401

    #: Internal fault or problem preventing action being taken
    #: [:rfc:`3977#appendix-C`]
    CODE_403 = 403

    #: No such newsgroup [:rfc:`3977#appendix-C`]
    CODE_411 = 411

    #: No newsgroup selected [:rfc:`3977#appendix-C`]
    CODE_412 = 412

    #: Current article number is invalid [:rfc:`3977#appendix-C`]
    CODE_420 = 420

    #: No next article in this group [:rfc:`3977#appendix-C`]
    CODE_421 = 421

    #: No previous article in this group [:rfc:`3977#appendix-C`]
    CODE_422 = 422

    #: No article with that number or in that range [:rfc:`3977#appendix-C`]
    CODE_423 = 423

    #: No article with that message-id [:rfc:`3977#appendix-C`]
    CODE_430 = 430

    #: Transfer not possible; try again later [:rfc:`4644#section-4`]
    CODE_431 = 431

    #: Article not wanted [:rfc:`3977#appendix-C`]
    CODE_435 = 435

    #: Transfer not possible or failed; try again later [:rfc:`3977#appendix-C`]
    CODE_436 = 436

    #: Transfer rejected; do not retry [:rfc:`3977#appendix-C`]
    CODE_437 = 437

    #: Article not wanted [:rfc:`4644#section-4`]
    CODE_438 = 438

    #: Transfer rejected; do not retry [:rfc:`4644#section-4`]
    CODE_439 = 439

    #: Posting not permitted [:rfc:`3977#appendix-C`]
    CODE_440 = 440

    #: Posting failed [:rfc:`3977#appendix-C`]
    CODE_441 = 441

    #: Command unavailable until the client has authenticated itself
    #: [:rfc:`3977#appendix-C`]
    CODE_480 = 480

    #: Authentication failed/rejected [:rfc:`4643#section-4`]
    CODE_481 = 481

    #: Authentication commands issued out of sequence or SASL protocol error
    #: [:rfc:`4643#section-4`]
    CODE_482 = 482

    #: Command unavailable until suitable privacy has been arranged
    #: [:rfc:`3977#appendix-C`]
    CODE_483 = 483

    #: Unknown command [:rfc:`3977#appendix-C`]
    CODE_500 = 500

    #: Syntax error in command [:rfc:`3977#appendix-C`]
    CODE_501 = 501

    #: Service permanently unavailable, or command not permitted
    #: [:rfc:`3977#appendix-C`]
    CODE_502 = 502

    #: Feature not supported [:rfc:`3977#appendix-C`]
    CODE_503 = 503

    #: Error in base64-encoding of an argument [:rfc:`3977#appendix-C`]
    CODE_504 = 504

    #: Can not initiate TLS negotiation [:rfc:`4642#section-4`]
    CODE_580 = 580

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 999):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ResponseCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 999):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if value // 10 % 10 == 9:
            #: Reserved for private use [:rfc:`3977#section-3.2`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return cls._unregistered_member(value, 'Unassigned')
