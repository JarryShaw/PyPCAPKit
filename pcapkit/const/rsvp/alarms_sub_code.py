# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RSVP Sub-Codes - 31 Alarms
================================

.. module:: pcapkit.const.rsvp.alarms_sub_code

This module contains the constant enumeration for **RSVP Sub-Codes - 31 Alarms**,
which is automatically generated from :class:`pcapkit.vendor.rsvp.alarms_sub_code.AlarmsSubCode`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['AlarmsSubCode']


class AlarmsSubCode(EnumRegistry, IntEnum):
    """[AlarmsSubCode] RSVP Sub-Codes - 31 Alarms"""

    #: aIS [:rfc:`3877`]
    aIS = 1

    #: callSetUpFailure [:rfc:`3877`]
    callSetUpFailure = 2

    #: degradedSignal [:rfc:`3877`]
    degradedSignal = 3

    #: farEndReceiverFailure [:rfc:`3877`]
    farEndReceiverFailure = 4

    #: framingError [:rfc:`3877`]
    framingError = 5

    #: lossOfFrame [:rfc:`3877`]
    lossOfFrame = 6

    #: lossOfPointer [:rfc:`3877`]
    lossOfPointer = 7

    #: lossOfSignal [:rfc:`3877`]
    lossOfSignal = 8

    #: payloadTypeMismatch [:rfc:`3877`]
    payloadTypeMismatch = 9

    #: transmissionError [:rfc:`3877`]
    transmissionError = 10

    #: remoteAlarmInterface [:rfc:`3877`]
    remoteAlarmInterface = 11

    #: excessiveBER [:rfc:`3877`]
    excessiveBER = 12

    #: pathTraceMismatch [:rfc:`3877`]
    pathTraceMismatch = 13

    #: unavailable [:rfc:`3877`]
    unavailable = 14

    #: signalLabelMismatch [:rfc:`3877`]
    signalLabelMismatch = 15

    #: lossOfMultiFrame [:rfc:`3877`]
    lossOfMultiFrame = 16

    #: receiveFailure [:rfc:`3877`]
    receiveFailure = 17

    #: transmitFailure [:rfc:`3877`]
    transmitFailure = 18

    #: modulationFailure [:rfc:`3877`]
    modulationFailure = 19

    #: demodulationFailure [:rfc:`3877`]
    demodulationFailure = 20

    #: broadcastChannelFailure [:rfc:`3877`]
    broadcastChannelFailure = 21

    #: connectionEstablishmentError [:rfc:`3877`]
    connectionEstablishmentError = 22

    #: invalidMessageReceived [:rfc:`3877`]
    invalidMessageReceived = 23

    #: localNodeTransmissionError [:rfc:`3877`]
    localNodeTransmissionError = 24

    #: remoteNodeTransmissionError [:rfc:`3877`]
    remoteNodeTransmissionError = 25

    #: routingFailure [:rfc:`3877`]
    routingFailure = 26

    #: backplaneFailure [:rfc:`3877`]
    backplaneFailure = 51

    #: dataSetProblem [:rfc:`3877`]
    dataSetProblem = 52

    #: equipmentIdentifierDuplication [:rfc:`3877`]
    equipmentIdentifierDuplication = 53

    #: externalIFDeviceProblem [:rfc:`3877`]
    externalIFDeviceProblem = 54

    #: lineCardProblem [:rfc:`3877`]
    lineCardProblem = 55

    #: multiplexerProblem [:rfc:`3877`]
    multiplexerProblem = 56

    #: nEIdentifierDuplication [:rfc:`3877`]
    nEIdentifierDuplication = 57

    #: powerProblem [:rfc:`3877`]
    powerProblem = 58

    #: processorProblem [:rfc:`3877`]
    processorProblem = 59

    #: protectionPathFailure [:rfc:`3877`]
    protectionPathFailure = 60

    #: receiverFailure [:rfc:`3877`]
    receiverFailure = 61

    #: replaceableUnitMissing [:rfc:`3877`]
    replaceableUnitMissing = 62

    #: replaceableUnitTypeMismatch [:rfc:`3877`]
    replaceableUnitTypeMismatch = 63

    #: synchronizationSourceMismatch [:rfc:`3877`]
    synchronizationSourceMismatch = 64

    #: terminalProblem [:rfc:`3877`]
    terminalProblem = 65

    #: timingProblem [:rfc:`3877`]
    timingProblem = 66

    #: transmitterFailure [:rfc:`3877`]
    transmitterFailure = 67

    #: trunkCardProblem [:rfc:`3877`]
    trunkCardProblem = 68

    #: replaceableUnitProblem [:rfc:`3877`]
    replaceableUnitProblem = 69

    #: realTimeClockFailure [:rfc:`3877`]
    realTimeClockFailure = 70

    #: antennaFailure [:rfc:`3877`]
    antennaFailure = 71

    #: batteryChargingFailure [:rfc:`3877`]
    batteryChargingFailure = 72

    #: diskFailure [:rfc:`3877`]
    diskFailure = 73

    #: frequencyHoppingFailure [:rfc:`3877`]
    frequencyHoppingFailure = 74

    #: iODeviceError [:rfc:`3877`]
    iODeviceError = 75

    #: lossOfSynchronisation [:rfc:`3877`]
    lossOfSynchronisation = 76

    #: lossOfRedundancy [:rfc:`3877`]
    lossOfRedundancy = 77

    #: powerSupplyFailure [:rfc:`3877`]
    powerSupplyFailure = 78

    #: signalQualityEvaluationFailure [:rfc:`3877`]
    signalQualityEvaluationFailure = 79

    #: tranceiverFailure [:rfc:`3877`]
    tranceiverFailure = 80

    #: protectionMechanismFailure [:rfc:`3877`]
    protectionMechanismFailure = 81

    #: protectingResourceFailure [:rfc:`3877`]
    protectingResourceFailure = 82

    #: airCompressorFailure [:rfc:`3877`]
    airCompressorFailure = 101

    #: airConditioningFailure [:rfc:`3877`]
    airConditioningFailure = 102

    #: airDryerFailure [:rfc:`3877`]
    airDryerFailure = 103

    #: batteryDischarging [:rfc:`3877`]
    batteryDischarging = 104

    #: batteryFailure [:rfc:`3877`]
    batteryFailure = 105

    #: commercialPowerFailure [:rfc:`3877`]
    commercialPowerFailure = 106

    #: coolingFanFailure [:rfc:`3877`]
    coolingFanFailure = 107

    #: engineFailure [:rfc:`3877`]
    engineFailure = 108

    #: fireDetectorFailure [:rfc:`3877`]
    fireDetectorFailure = 109

    #: fuseFailure [:rfc:`3877`]
    fuseFailure = 110

    #: generatorFailure [:rfc:`3877`]
    generatorFailure = 111

    #: lowBatteryThreshold [:rfc:`3877`]
    lowBatteryThreshold = 112

    #: pumpFailure [:rfc:`3877`]
    pumpFailure = 113

    #: rectifierFailure [:rfc:`3877`]
    rectifierFailure = 114

    #: rectifierHighVoltage [:rfc:`3877`]
    rectifierHighVoltage = 115

    #: rectifierLowFVoltage [:rfc:`3877`]
    rectifierLowFVoltage = 116

    #: ventilationsSystemFailure [:rfc:`3877`]
    ventilationsSystemFailure = 117

    #: enclosureDoorOpen [:rfc:`3877`]
    enclosureDoorOpen = 118

    #: explosiveGas [:rfc:`3877`]
    explosiveGas = 119

    #: fire [:rfc:`3877`]
    fire = 120

    #: flood [:rfc:`3877`]
    flood = 121

    #: highHumidity [:rfc:`3877`]
    highHumidity = 122

    #: highTemperature [:rfc:`3877`]
    highTemperature = 123

    #: highWind [:rfc:`3877`]
    highWind = 124

    #: iceBuildUp [:rfc:`3877`]
    iceBuildUp = 125

    #: intrusionDetection [:rfc:`3877`]
    intrusionDetection = 126

    #: lowFuel [:rfc:`3877`]
    lowFuel = 127

    #: lowHumidity [:rfc:`3877`]
    lowHumidity = 128

    #: lowCablePressure [:rfc:`3877`]
    lowCablePressure = 129

    #: lowTemperatue [:rfc:`3877`]
    lowTemperatue = 130

    #: lowWater [:rfc:`3877`]
    lowWater = 131

    #: smoke [:rfc:`3877`]
    smoke = 132

    #: toxicGas [:rfc:`3877`]
    toxicGas = 133

    #: coolingSystemFailure [:rfc:`3877`]
    coolingSystemFailure = 134

    #: externalEquipmentFailure [:rfc:`3877`]
    externalEquipmentFailure = 135

    #: externalPointFailure [:rfc:`3877`]
    externalPointFailure = 136

    #: storageCapacityProblem [:rfc:`3877`]
    storageCapacityProblem = 151

    #: memoryMismatch [:rfc:`3877`]
    memoryMismatch = 152

    #: corruptData [:rfc:`3877`]
    corruptData = 153

    #: outOfCPUCycles [:rfc:`3877`]
    outOfCPUCycles = 154

    #: sfwrEnvironmentProblem [:rfc:`3877`]
    sfwrEnvironmentProblem = 155

    #: sfwrDownloadFailure [:rfc:`3877`]
    sfwrDownloadFailure = 156

    #: lossOfRealTimel [:rfc:`3877`]
    lossOfRealTimel = 157

    #: applicationSubsystemFailure [:rfc:`3877`]
    applicationSubsystemFailure = 158

    #: configurationOrCustomisationError [:rfc:`3877`]
    configurationOrCustomisationError = 159

    #: databaseInconsistency [:rfc:`3877`]
    databaseInconsistency = 160

    #: fileError [:rfc:`3877`]
    fileError = 161

    #: outOfMemory [:rfc:`3877`]
    outOfMemory = 162

    #: softwareError [:rfc:`3877`]
    softwareError = 163

    #: timeoutExpired [:rfc:`3877`]
    timeoutExpired = 164

    #: underlayingResourceUnavailable [:rfc:`3877`]
    underlayingResourceUnavailable = 165

    #: versionMismatch [:rfc:`3877`]
    versionMismatch = 166

    #: bandwidthReduced [:rfc:`3877`]
    bandwidthReduced = 201

    #: congestion [:rfc:`3877`]
    congestion = 202

    #: excessiveErrorRate [:rfc:`3877`]
    excessiveErrorRate = 203

    #: excessiveResponseTime [:rfc:`3877`]
    excessiveResponseTime = 204

    #: excessiveRetransmissionRate [:rfc:`3877`]
    excessiveRetransmissionRate = 205

    #: reducedLoggingCapability [:rfc:`3877`]
    reducedLoggingCapability = 206

    #: systemResourcesOverload [:rfc:`3877`]
    systemResourcesOverload = 207

    #: adapterError [:rfc:`3877`]
    adapterError = 500

    #: applicationSubsystemFailture [:rfc:`3877`]
    applicationSubsystemFailture = 501

    #: bandwidthReducedX733 [:rfc:`3877`]
    bandwidthReducedX733 = 502

    #: callEstablishmentError [:rfc:`3877`]
    callEstablishmentError = 503

    #: communicationsProtocolError [:rfc:`3877`]
    communicationsProtocolError = 504

    #: communicationsSubsystemFailure [:rfc:`3877`]
    communicationsSubsystemFailure = 505

    #: configurationOrCustomizationError [:rfc:`3877`]
    configurationOrCustomizationError = 506

    #: congestionX733 [:rfc:`3877`]
    congestionX733 = 507

    #: coruptData [:rfc:`3877`]
    coruptData = 508

    #: cpuCyclesLimitExceeded [:rfc:`3877`]
    cpuCyclesLimitExceeded = 509

    #: dataSetOrModemError [:rfc:`3877`]
    dataSetOrModemError = 510

    #: degradedSignalX733 [:rfc:`3877`]
    degradedSignalX733 = 511

    #: dteDceInterfaceError [:rfc:`3877`]
    dteDceInterfaceError = 512

    #: enclosureDoorOpenX733 [:rfc:`3877`]
    enclosureDoorOpenX733 = 513

    #: equipmentMalfunction [:rfc:`3877`]
    equipmentMalfunction = 514

    #: excessiveVibration [:rfc:`3877`]
    excessiveVibration = 515

    #: fileErrorX733 [:rfc:`3877`]
    fileErrorX733 = 516

    #: fireDetected [:rfc:`3877`]
    fireDetected = 517

    #: framingErrorX733 [:rfc:`3877`]
    framingErrorX733 = 518

    #: heatingVentCoolingSystemProblem [:rfc:`3877`]
    heatingVentCoolingSystemProblem = 519

    #: humidityUnacceptable [:rfc:`3877`]
    humidityUnacceptable = 520

    #: inputOutputDeviceError [:rfc:`3877`]
    inputOutputDeviceError = 521

    #: inputDeviceError [:rfc:`3877`]
    inputDeviceError = 522

    #: lanError [:rfc:`3877`]
    lanError = 523

    #: leakDetected [:rfc:`3877`]
    leakDetected = 524

    #: localNodeTransmissionErrorX733 [:rfc:`3877`]
    localNodeTransmissionErrorX733 = 525

    #: lossOfFrameX733 [:rfc:`3877`]
    lossOfFrameX733 = 526

    #: lossOfSignalX733 [:rfc:`3877`]
    lossOfSignalX733 = 527

    #: materialSupplyExhausted [:rfc:`3877`]
    materialSupplyExhausted = 528

    #: multiplexerProblemX733 [:rfc:`3877`]
    multiplexerProblemX733 = 529

    #: outOfMemoryX733 [:rfc:`3877`]
    outOfMemoryX733 = 530

    #: ouputDeviceError [:rfc:`3877`]
    ouputDeviceError = 531

    #: performanceDegraded [:rfc:`3877`]
    performanceDegraded = 532

    #: powerProblems [:rfc:`3877`]
    powerProblems = 533

    #: pressureUnacceptable [:rfc:`3877`]
    pressureUnacceptable = 534

    #: processorProblems [:rfc:`3877`]
    processorProblems = 535

    #: pumpFailureX733 [:rfc:`3877`]
    pumpFailureX733 = 536

    #: queueSizeExceeded [:rfc:`3877`]
    queueSizeExceeded = 537

    #: receiveFailureX733 [:rfc:`3877`]
    receiveFailureX733 = 538

    #: receiverFailureX733 [:rfc:`3877`]
    receiverFailureX733 = 539

    #: remoteNodeTransmissionErrorX733 [:rfc:`3877`]
    remoteNodeTransmissionErrorX733 = 540

    #: resourceAtOrNearingCapacity [:rfc:`3877`]
    resourceAtOrNearingCapacity = 541

    #: responseTimeExecessive [:rfc:`3877`]
    responseTimeExecessive = 542

    #: retransmissionRateExcessive [:rfc:`3877`]
    retransmissionRateExcessive = 543

    #: softwareErrorX733 [:rfc:`3877`]
    softwareErrorX733 = 544

    #: softwareProgramAbnormallyTerminated [:rfc:`3877`]
    softwareProgramAbnormallyTerminated = 545

    #: softwareProgramError [:rfc:`3877`]
    softwareProgramError = 546

    #: storageCapacityProblemX733 [:rfc:`3877`]
    storageCapacityProblemX733 = 547

    #: temperatureUnacceptable [:rfc:`3877`]
    temperatureUnacceptable = 548

    #: thresholdCrossed [:rfc:`3877`]
    thresholdCrossed = 549

    #: timingProblemX733 [:rfc:`3877`]
    timingProblemX733 = 550

    #: toxicLeakDetected [:rfc:`3877`]
    toxicLeakDetected = 551

    #: transmitFailureX733 [:rfc:`3877`]
    transmitFailureX733 = 552

    #: transmiterFailure [:rfc:`3877`]
    transmiterFailure = 553

    #: underlyingResourceUnavailable [:rfc:`3877`]
    underlyingResourceUnavailable = 554

    #: versionMismatchX733 [:rfc:`3877`]
    versionMismatchX733 = 555

    #: authenticationFailure [:rfc:`3877`]
    authenticationFailure = 600

    #: breachOfConfidentiality [:rfc:`3877`]
    breachOfConfidentiality = 601

    #: cableTamper [:rfc:`3877`]
    cableTamper = 602

    #: delayedInformation [:rfc:`3877`]
    delayedInformation = 603

    #: denialOfService [:rfc:`3877`]
    denialOfService = 604

    #: duplicateInformation [:rfc:`3877`]
    duplicateInformation = 605

    #: informationMissing [:rfc:`3877`]
    informationMissing = 606

    #: informationModificationDetected [:rfc:`3877`]
    informationModificationDetected = 607

    #: informationOutOfSequence [:rfc:`3877`]
    informationOutOfSequence = 608

    #: keyExpired [:rfc:`3877`]
    keyExpired = 609

    #: nonRepudiationFailure [:rfc:`3877`]
    nonRepudiationFailure = 610

    #: outOfHoursActivity [:rfc:`3877`]
    outOfHoursActivity = 611

    #: outOfService [:rfc:`3877`]
    outOfService = 612

    #: proceduralError [:rfc:`3877`]
    proceduralError = 613

    #: unauthorizedAccessAttempt [:rfc:`3877`]
    unauthorizedAccessAttempt = 614

    #: unexpectedInformation [:rfc:`3877`]
    unexpectedInformation = 615

    #: other [:rfc:`3877`]
    other = 1024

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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> AlarmsSubCode:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0 <= value <= 0:
            #: Reserved for special purposes
            return cls._unregistered_member(value, 'Reserved')
        if 27 <= value <= 50:
            #: Reserved for communications alarm related probable causes
            return cls._unregistered_member(value, 'Reserved')
        if 83 <= value <= 100:
            #: Reserved for equipment alarm related probable causes
            return cls._unregistered_member(value, 'Reserved')
        if 137 <= value <= 150:
            #: Reserved for environmental alarm related probable causes
            return cls._unregistered_member(value, 'Reserved')
        if 168 <= value <= 200:
            #: Reserved for processing error alarm related probable causes
            return cls._unregistered_member(value, 'Reserved')
        return cls._unregistered_member(value, 'Unassigned')
