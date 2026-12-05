#!/usr/bin/env python3
"""Integration tests for SNMP DateAndTime (RFC 2579) audit evidence handoff.

Scenario:
  SNMP audit records of network device configuration changes are handed off to
  a separate management tool and correlated with operations recorded by the
  management station. The handoff must never manufacture evidence that the
  device clock itself was modified.

The tests exercise the complete, fully offline chain:

    SNMP wire octets (DateAndTime, RFC 2579)
        -> parse (RFC2579DateTime, explicit time zone)
        -> JSON handoff document (written to disk)
        -> restore from the JSON document
        -> correlation with management operation records

and assert, at every stage, that the three semantic facets of an instant stay
mutually consistent:

  1. the device wall time (year .. deciseconds as displayed on the device);
  2. the source time zone (direction / hours / minutes from UTC);
  3. the absolute instant (normalized POSIX timestamp, seconds since the epoch).

Two classes of anomalies are kept strictly apart:

  * device-origin clock changes - the device wall time itself changes between
    two authentic records; the handoff is faithful, so no drift is reported;
  * tool-introduced drift - a handoff stage alters a facet of a record while
    the record is being copied, potentially leaving the displayed wall time
    untouched. A finding must name the handoff stage where the drift occurred.

Because equal wall time does not imply an unchanged instant, the verifier never
accepts an unchanged display string as proof that the evidence is unchanged:
the time zone facet and the absolute instant are always checked independently.

All evidence is embedded in this module as byte literals and the only artifacts
written to disk are JSON audit records inside a temporary directory. The tests
perform no network access.
"""

import contextlib
import copy
import decimal
import json
import os
import tempfile
import unittest

from dfdatetime import posix_time
from dfdatetime import rfc2579_date_time
from dfdatetime import serializer

# Handoff pipeline stages. A drift finding always carries one of these labels so
# that a failure points at the exact handoff stage that moved the evidence.
STAGE_PARSE = "parse-snmp-dateandtime"
STAGE_JSON_SERIALIZE = "json-serialization"
STAGE_JSON_RESTORE = "json-restore"
STAGE_CORRELATION = "management-correlation"

# Correlation window: a device event and a management operation describe the
# same action when their absolute instants differ by at most this many seconds.
CORRELATION_WINDOW_SECONDS = decimal.Decimal("30")


class SNMPDateAndTimeParser:
    """Parses raw SNMP DateAndTime (RFC 2579) octets."""

    @staticmethod
    def Parse(wire_octets):
        """Parses an SNMP DateAndTime value into an RFC2579DateTime.

        The SNMP DateAndTime textual convention (RFC 2579) is either 8 octets
        (local time, no time zone) or 11 octets (local time followed by an
        explicit UTC offset). Audit evidence that has to be correlated across
        devices uses the 11-octet form; an 8-octet value cannot be placed on an
        absolute timeline and is therefore rejected rather than guessed at.

        Args:
          wire_octets (bytes): 11 raw SNMP DateAndTime octets, ordered as year
              (big-endian), month, day, hour, minute, second, decisecond,
              direction from UTC (0x2b '+' or 0x2d '-'), hours from UTC,
              minutes from UTC, per RFC 2579.

        Returns:
          rfc2579_date_time.RFC2579DateTime: parsed date and time value.

        Raises:
          ValueError: if the value is not an 11-octet, time-zone-aware
              DateAndTime value or if any field is outside its RFC 2579 bounds.
        """
        if not isinstance(wire_octets, (bytes, bytearray)):
            raise ValueError("SNMP DateAndTime value must be raw octets.")

        if len(wire_octets) != 11:
            raise ValueError(
                "Only time-zone-aware 11-octet DateAndTime values can be "
                f"correlated; got {len(wire_octets):d} octets."
            )

        year = (wire_octets[0] << 8) | wire_octets[1]
        direction_octet = wire_octets[8]
        if direction_octet == 0x2B:
            direction = "+"
        elif direction_octet == 0x2D:
            direction = "-"
        else:
            raise ValueError("Invalid direction from UTC octet in DateAndTime value.")

        # Octet layout: year(0-1), month(2), day(3), hour(4), minute(5),
        # second(6), decisecond(7), direction(8), offset hours(9), offset
        # minutes(10).
        rfc2579_date_time_tuple = (
            year,
            wire_octets[2],
            wire_octets[3],
            wire_octets[4],
            wire_octets[5],
            wire_octets[6],
            wire_octets[7],
            direction,
            wire_octets[9],
            wire_octets[10],
        )

        return rfc2579_date_time.RFC2579DateTime(
            rfc2579_date_time_tuple=rfc2579_date_time_tuple
        )


class DeviceAuditRecord:
    """A single SNMP audit record emitted by a network device.

    Attributes:
      record_id (str): unique record identifier.
      device_id (str): identifier of the device that emitted the record.
      event_type (str): kind of audited event, e.g. "config-change".
      date_time (rfc2579_date_time.RFC2579DateTime): time at which the device
          recorded the event, with the device time zone attached.
      wire_octets (bytes): raw SNMP DateAndTime octets as collected.
    """

    def __init__(self, record_id, device_id, event_type, date_time, wire_octets):
        """Initializes a device audit record."""
        self.record_id = record_id
        self.device_id = device_id
        self.event_type = event_type
        self.date_time = date_time
        self.wire_octets = bytes(wire_octets)

    def CopyToHandoffDict(self):
        """Copies the record into a JSON-serializable handoff dictionary.

        The raw octets and the parsed time value are both handed over, so the
        receiving tool can re-parse the wire value independently instead of
        trusting a rendered display string.
        """
        return {
            "__record_type__": "DeviceAuditRecord",
            "record_id": self.record_id,
            "device_id": self.device_id,
            "event_type": self.event_type,
            "snmp_date_and_time_octets": self.wire_octets.hex(),
            "date_time": serializer.Serializer.ConvertDateTimeValuesToJSON(
                self.date_time
            ),
        }

    @classmethod
    def CreateFromHandoffDict(cls, handoff_dict):
        """Restores a device audit record from a handoff dictionary."""
        date_time = serializer.Serializer.ConvertJSONToDateTimeValues(
            copy.deepcopy(handoff_dict["date_time"])
        )
        return cls(
            record_id=handoff_dict["record_id"],
            device_id=handoff_dict["device_id"],
            event_type=handoff_dict["event_type"],
            date_time=date_time,
            wire_octets=bytes.fromhex(handoff_dict["snmp_date_and_time_octets"]),
        )


class ManagementOperationRecord:
    """An operation recorded by the management station.

    Management time is kept on the UTC timeline as a POSIX timestamp.

    Attributes:
      operation_id (str): unique operation identifier.
      administrator (str): account that performed the operation.
      action (str): management action, e.g. "apply-configuration".
      date_time (posix_time.PosixTime): UTC instant of the operation.
    """

    def __init__(self, operation_id, administrator, action, date_time):
        """Initializes a management operation record."""
        self.operation_id = operation_id
        self.administrator = administrator
        self.action = action
        self.date_time = date_time

    def CopyToHandoffDict(self):
        """Copies the operation into a JSON-serializable handoff dictionary."""
        return {
            "__record_type__": "ManagementOperationRecord",
            "operation_id": self.operation_id,
            "administrator": self.administrator,
            "action": self.action,
            "date_time": serializer.Serializer.ConvertDateTimeValuesToJSON(
                self.date_time
            ),
        }

    @classmethod
    def CreateFromHandoffDict(cls, handoff_dict):
        """Restores a management operation record from a handoff dictionary."""
        date_time = serializer.Serializer.ConvertJSONToDateTimeValues(
            copy.deepcopy(handoff_dict["date_time"])
        )
        return cls(
            operation_id=handoff_dict["operation_id"],
            administrator=handoff_dict["administrator"],
            action=handoff_dict["action"],
            date_time=date_time,
        )


class DriftFinding:
    """Evidence drift attributed to a specific handoff stage.

    Attributes:
      stage (str): handoff stage that introduced the drift, one of the STAGE_*
          constants.
      record_id (str): identifier of the affected record.
      facet (str): semantic facet that changed, one of "wall-time",
          "time-zone" or "absolute-instant".
      expected (object): facet value before the handoff stage.
      observed (object): facet value after the handoff stage.
    """

    def __init__(self, stage, record_id, facet, expected, observed):
        """Initializes a drift finding."""
        self.stage = stage
        self.record_id = record_id
        self.facet = facet
        self.expected = expected
        self.observed = observed

    def __eq__(self, other):
        if not isinstance(other, DriftFinding):
            return False
        return (
            self.stage == other.stage
            and self.record_id == other.record_id
            and self.facet == other.facet
            and self.expected == other.expected
            and self.observed == other.observed
        )

    def __repr__(self):
        return (
            f"DriftFinding(stage={self.stage!r}, record={self.record_id!r}, "
            f"facet={self.facet!r}, expected={self.expected!r}, "
            f"observed={self.observed!r})"
        )


class EvidenceFidelityVerifier:
    """Verifies the three semantic facets of SNMP audit evidence.

    The wall-time facet is what an operator sees on the device. The time-zone
    facet anchors that wall time to UTC. Together they determine the absolute
    instant. All three are compared independently: two records with identical
    wall time but different time zones are different instants and must never be
    treated as identical evidence.
    """

    WALL_TIME_FACET = "wall-time"
    TIME_ZONE_FACET = "time-zone"
    ABSOLUTE_INSTANT_FACET = "absolute-instant"

    @staticmethod
    def GetWallTimeFacet(date_time):
        """Returns the device wall-time facet as an element tuple."""
        return (
            date_time.year,
            date_time.month,
            date_time.day_of_month,
            date_time.hours,
            date_time.minutes,
            date_time.seconds,
            date_time.deciseconds,
        )

    @staticmethod
    def GetTimeZoneFacet(date_time):
        """Returns the source time-zone facet as an offset in minutes from UTC."""
        return date_time.time_zone_offset

    @staticmethod
    def GetAbsoluteInstantFacet(date_time):
        """Returns the absolute-instant facet as a normalized POSIX timestamp."""
        return date_time._GetNormalizedTimestamp()  # pylint: disable=protected-access

    @classmethod
    def CompareDateTimeValues(cls, stage, record_id, expected, observed):
        """Compares two date time values facet by facet.

        Args:
          stage (str): handoff stage being checked.
          record_id (str): identifier of the record being checked.
          expected (dfdatetime.DateTimeValues): date time value before the stage.
          observed (dfdatetime.DateTimeValues): date time value after the stage.

        Returns:
          list[DriftFinding]: one finding per facet that changed; empty when the
              observed value preserves every facet of the expected value.
        """
        findings = []

        expected_wall_time = cls.GetWallTimeFacet(expected)
        observed_wall_time = cls.GetWallTimeFacet(observed)
        if expected_wall_time != observed_wall_time:
            findings.append(
                DriftFinding(
                    stage,
                    record_id,
                    cls.WALL_TIME_FACET,
                    expected_wall_time,
                    observed_wall_time,
                )
            )

        expected_time_zone = cls.GetTimeZoneFacet(expected)
        observed_time_zone = cls.GetTimeZoneFacet(observed)
        if expected_time_zone != observed_time_zone:
            findings.append(
                DriftFinding(
                    stage,
                    record_id,
                    cls.TIME_ZONE_FACET,
                    expected_time_zone,
                    observed_time_zone,
                )
            )

        expected_instant = cls.GetAbsoluteInstantFacet(expected)
        observed_instant = cls.GetAbsoluteInstantFacet(observed)
        if expected_instant != observed_instant:
            findings.append(
                DriftFinding(
                    stage,
                    record_id,
                    cls.ABSOLUTE_INSTANT_FACET,
                    expected_instant,
                    observed_instant,
                )
            )

        return findings

    @classmethod
    def VerifyParsedRecord(cls, record_id, wire_octets, parsed_date_time):
        """Verifies the parse stage against the raw SNMP octets.

        Re-parsing the original octets yields the reference value; the parsed
        value must match it on all three facets.
        """
        reference = SNMPDateAndTimeParser.Parse(wire_octets)
        return cls.CompareDateTimeValues(
            STAGE_PARSE, record_id, reference, parsed_date_time
        )

    @classmethod
    def VerifyRestoredRecord(cls, record_id, original_date_time, restored_date_time):
        """Verifies the JSON restore stage against the parsed value."""
        return cls.CompareDateTimeValues(
            STAGE_JSON_RESTORE, record_id, original_date_time, restored_date_time
        )


class AuditHandoffPipeline:
    """Offline SNMP audit evidence handoff pipeline.

    The pipeline models the tool chain under test. Every stage returns drift
    findings instead of raising, so a test can assert both that the faithful
    pipeline reports no drift and that a deliberately faulty stage is identified
    by name.
    """

    def __init__(self):
        """Initializes the handoff pipeline."""
        self._verifier = EvidenceFidelityVerifier()

    def ParseStage(self, raw_records):
        """Parses raw SNMP records into device audit records."""
        parsed_records = []
        findings = []
        for raw_record in raw_records:
            date_time = SNMPDateAndTimeParser.Parse(raw_record["snmp_date_and_time"])
            record = DeviceAuditRecord(
                record_id=raw_record["record_id"],
                device_id=raw_record["device_id"],
                event_type=raw_record["event_type"],
                date_time=date_time,
                wire_octets=raw_record["snmp_date_and_time"],
            )
            parsed_records.append(record)
            findings.extend(
                self._verifier.VerifyParsedRecord(
                    record.record_id, record.wire_octets, record.date_time
                )
            )
        return parsed_records, findings

    def SerializeStage(
        self, device_records, management_records, output_path, reference_records=None
    ):
        """Writes the JSON audit handoff document to disk.

        Args:
          device_records (list[DeviceAuditRecord]): records to serialize.
          management_records (list[ManagementOperationRecord]): management
              operations to serialize.
          output_path (str): path of the JSON audit document to write.
          reference_records (Optional[list[DeviceAuditRecord]]): trusted pre-stage
              records to verify the serialized document against. When a faulty
              handoff tool mutates ``device_records`` before serialization, the
              references are what the on-disk evidence must still match.
        """
        findings = []
        reference_by_id = {
            record.record_id: record for record in (reference_records or device_records)
        }
        handoff_document = {
            "handoff_format": "snmp-audit-handoff/1",
            "device_audit_records": [
                record.CopyToHandoffDict() for record in device_records
            ],
            "management_operation_records": [
                record.CopyToHandoffDict() for record in management_records
            ],
        }

        # The on-disk document is the evidence handed over; the serialized time
        # dictionaries must already contain all three facets of every instant.
        for record in device_records:
            serialized_dict = next(
                entry["date_time"]
                for entry in handoff_document["device_audit_records"]
                if entry["record_id"] == record.record_id
            )
            findings.extend(
                self._VerifySerializedDict(
                    STAGE_JSON_SERIALIZE,
                    reference_by_id[record.record_id],
                    serialized_dict,
                )
            )

        with open(output_path, "w", encoding="utf-8") as handoff_file:
            json.dump(handoff_document, handoff_file, indent=2, sort_keys=True)

        return findings

    def RestoreStage(self, input_path, original_device_records):
        """Restores device and management records from a JSON handoff document."""
        with open(input_path, "r", encoding="utf-8") as handoff_file:
            handoff_document = json.load(handoff_file)

        restored_device_records = [
            DeviceAuditRecord.CreateFromHandoffDict(entry)
            for entry in handoff_document["device_audit_records"]
        ]
        restored_management_records = [
            ManagementOperationRecord.CreateFromHandoffDict(entry)
            for entry in handoff_document["management_operation_records"]
        ]

        findings = []
        originals_by_id = {
            record.record_id: record for record in original_device_records
        }
        for restored_record in restored_device_records:
            original_record = originals_by_id[restored_record.record_id]
            findings.extend(
                self._verifier.VerifyRestoredRecord(
                    restored_record.record_id,
                    original_record.date_time,
                    restored_record.date_time,
                )
            )
            # The raw octets must survive the handoff byte for byte.
            if restored_record.wire_octets != original_record.wire_octets:
                findings.append(
                    DriftFinding(
                        STAGE_JSON_RESTORE,
                        restored_record.record_id,
                        EvidenceFidelityVerifier.WALL_TIME_FACET,
                        original_record.wire_octets.hex(),
                        restored_record.wire_octets.hex(),
                    )
                )

        return restored_device_records, restored_management_records, findings

    def CorrelateStage(self, device_records, management_records):
        """Correlates device events with management operations on absolute time.

        Correlation uses normalized timestamps only, so devices in different
        time zones correlate correctly. Each device event is paired with the
        management operation inside the correlation window whose absolute
        instant is closest.
        """
        findings = []
        correlations = []
        for device_record in device_records:
            event_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(
                device_record.date_time
            )
            best_operation = None
            best_distance = None
            for management_record in management_records:
                operation_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(
                    management_record.date_time
                )
                distance = abs(operation_instant - event_instant)
                if distance <= CORRELATION_WINDOW_SECONDS and (
                    best_distance is None or distance < best_distance
                ):
                    best_distance = distance
                    best_operation = management_record

            correlations.append((device_record, best_operation, best_distance))

        # The correlation stage must not reinterpret any instant; recomputing the
        # instants from the records handed to this stage must be stable.
        for device_record in device_records:
            reparsed = SNMPDateAndTimeParser.Parse(device_record.wire_octets)
            findings.extend(
                self._verifier.CompareDateTimeValues(
                    STAGE_CORRELATION,
                    device_record.record_id,
                    reparsed,
                    device_record.date_time,
                )
            )

        return correlations, findings

    @staticmethod
    def _VerifySerializedDict(stage, record, serialized_dict):
        """Verifies that a serialized time dict still carries all three facets."""
        findings = []
        tuple_value = serialized_dict.get("rfc2579_date_time_tuple")
        if tuple_value is None:
            raise ValueError(
                "Handoff document lost the RFC2579 date-time tuple for record "
                f"{record.record_id!r}."
            )

        serialized_wall_time = tuple_value[0:7]
        expected_wall_time = EvidenceFidelityVerifier.GetWallTimeFacet(record.date_time)
        if serialized_wall_time != expected_wall_time:
            findings.append(
                DriftFinding(
                    stage,
                    record.record_id,
                    EvidenceFidelityVerifier.WALL_TIME_FACET,
                    expected_wall_time,
                    serialized_wall_time,
                )
            )

        sign, offset_hours, offset_minutes = tuple_value[7:10]
        serialized_time_zone = (offset_hours * 60) + offset_minutes
        if sign == "-":
            serialized_time_zone = -serialized_time_zone
        expected_time_zone = EvidenceFidelityVerifier.GetTimeZoneFacet(record.date_time)
        if serialized_time_zone != expected_time_zone:
            findings.append(
                DriftFinding(
                    stage,
                    record.record_id,
                    EvidenceFidelityVerifier.TIME_ZONE_FACET,
                    expected_time_zone,
                    serialized_time_zone,
                )
            )

        restored = serializer.Serializer.ConvertJSONToDateTimeValues(
            copy.deepcopy(serialized_dict)
        )
        expected_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(
            record.date_time
        )
        observed_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(restored)
        if observed_instant != expected_instant:
            findings.append(
                DriftFinding(
                    stage,
                    record.record_id,
                    EvidenceFidelityVerifier.ABSOLUTE_INSTANT_FACET,
                    expected_instant,
                    observed_instant,
                )
            )

        return findings


class DeviceClockChangeDetector:
    """Detects authentic device-origin clock changes between two records.

    A device clock change is established only from authentic records whose own
    evidence is internally consistent (wall time + time zone agree with the
    absolute instant). It is a property of the device, not of the handoff, and
    therefore never produces a drift finding.
    """

    @staticmethod
    def GetClockChange(earlier_record, later_record):
        """Returns a description of a device clock change, or None.

        The records must come from the same device and be presented in the order
        in which they were collected. A clock change is reported when the later
        record's instant does not advance relative to the earlier one, or when
        the device changes its UTC offset even if the displayed wall digits are
        unchanged.
        """
        if earlier_record.device_id != later_record.device_id:
            raise ValueError("Clock changes can only be compared per device.")

        earlier_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(
            earlier_record.date_time
        )
        later_instant = EvidenceFidelityVerifier.GetAbsoluteInstantFacet(
            later_record.date_time
        )
        earlier_wall_time = EvidenceFidelityVerifier.GetWallTimeFacet(
            earlier_record.date_time
        )
        later_wall_time = EvidenceFidelityVerifier.GetWallTimeFacet(
            later_record.date_time
        )
        earlier_offset = EvidenceFidelityVerifier.GetTimeZoneFacet(
            earlier_record.date_time
        )
        later_offset = EvidenceFidelityVerifier.GetTimeZoneFacet(later_record.date_time)

        offset_change = later_offset - earlier_offset
        instant_delta = later_instant - earlier_instant

        # An offset reconfiguration is identified by the device changing its UTC
        # offset, even when the displayed wall digits are identical. It takes
        # precedence over the generic backward-jump classification.
        if offset_change != 0:
            return {
                "kind": "time-zone-reconfigured",
                "record_ids": (earlier_record.record_id, later_record.record_id),
                "instant_delta_seconds": instant_delta,
                "offset_change_minutes": offset_change,
                "wall_time_changed": earlier_wall_time != later_wall_time,
            }

        if later_instant < earlier_instant:
            return {
                "kind": "clock-reset-backwards",
                "record_ids": (earlier_record.record_id, later_record.record_id),
                "instant_delta_seconds": instant_delta,
                "offset_change_minutes": offset_change,
                "wall_time_changed": earlier_wall_time != later_wall_time,
            }

        return None


class SNMPAuditHandoffIntegrationTest(unittest.TestCase):
    """Integration tests for the SNMP audit evidence handoff chain."""

    # pylint: disable=protected-access

    def setUp(self):
        """Sets up offline SNMP and management evidence."""
        # Device A: Tokyo switch, wall time with a +09:00 offset.
        self.device_a_wire_event_1 = bytes.fromhex("07ea030a0e2005032b0900")
        self.device_a_wire_event_2 = bytes.fromhex("07ea030a0e202f012b0900")
        # Authentic clock reset on device A: an event collected later carries an
        # earlier wall time. The offset stays +09:00; the device clock moved.
        self.device_a_wire_event_3 = bytes.fromhex("07ea030a0e1e0a002b0900")

        # Device B: New York router, wall time with a -05:00 offset. Event 1
        # names the same absolute instant as device A event 1 despite entirely
        # different wall digits.
        self.device_b_wire_event_1 = bytes.fromhex("07ea030a002005032d0500")
        self.device_b_wire_event_2 = bytes.fromhex("07ea030a002114072d0500")
        # Device B reconfigures its offset -05:00 -> -04:00. The wall digits are
        # identical to event 2 but the absolute instant shifts by one hour.
        self.device_b_wire_event_3 = bytes.fromhex("07ea030a002114072d0400")

        self.raw_device_records = [
            {
                "record_id": "A-1",
                "device_id": "switch-tokyo-01",
                "event_type": "config-change",
                "snmp_date_and_time": self.device_a_wire_event_1,
            },
            {
                "record_id": "A-2",
                "device_id": "switch-tokyo-01",
                "event_type": "config-save",
                "snmp_date_and_time": self.device_a_wire_event_2,
            },
            {
                "record_id": "A-3",
                "device_id": "switch-tokyo-01",
                "event_type": "config-change",
                "snmp_date_and_time": self.device_a_wire_event_3,
            },
            {
                "record_id": "B-1",
                "device_id": "router-nyc-01",
                "event_type": "config-change",
                "snmp_date_and_time": self.device_b_wire_event_1,
            },
            {
                "record_id": "B-2",
                "device_id": "router-nyc-01",
                "event_type": "config-save",
                "snmp_date_and_time": self.device_b_wire_event_2,
            },
            {
                "record_id": "B-3",
                "device_id": "router-nyc-01",
                "event_type": "config-change",
                "snmp_date_and_time": self.device_b_wire_event_3,
            },
        ]

        # Management station records are UTC POSIX instants.
        self.management_records = [
            ManagementOperationRecord(
                "M-1",
                "ops-admin",
                "apply-configuration",
                posix_time.PosixTime(timestamp=1773120730),
            ),
            ManagementOperationRecord(
                "M-2",
                "ops-admin",
                "save-configuration",
                posix_time.PosixTime(timestamp=1773120750),
            ),
            ManagementOperationRecord(
                "M-3",
                "ops-admin",
                "rotate-credentials",
                posix_time.PosixTime(timestamp=1773120900),
            ),
        ]

        self.pipeline = AuditHandoffPipeline()
        self.verifier = EvidenceFidelityVerifier()

    def _RunFaithfulHandoff(self):
        """Runs the complete faithful handoff chain inside a temp directory.

        Returns:
          dict[str, object]: the parsed and restored records, correlations and
              all drift findings, together with the on-disk handoff path. The
              temporary directory is removed again by the test cleanup, so tests
              can inspect the JSON audit document for the duration of the test.
        """
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        temporary_directory = stack.enter_context(tempfile.TemporaryDirectory())
        handoff_path = os.path.join(temporary_directory, "snmp-audit-handoff.json")

        parsed_records, parse_findings = self.pipeline.ParseStage(
            self.raw_device_records
        )
        serialize_findings = self.pipeline.SerializeStage(
            parsed_records, self.management_records, handoff_path
        )
        restored_records, restored_management, restore_findings = (
            self.pipeline.RestoreStage(handoff_path, parsed_records)
        )
        correlations, correlation_findings = self.pipeline.CorrelateStage(
            restored_records, restored_management
        )

        self.assertTrue(os.path.exists(handoff_path))
        return {
            "path": handoff_path,
            "parsed": parsed_records,
            "restored": restored_records,
            "restored_management": restored_management,
            "correlations": correlations,
            "findings": (
                parse_findings
                + serialize_findings
                + restore_findings
                + correlation_findings
            ),
        }

    def testParsePreservesWallTimeTimeZoneAndAbsoluteInstant(self):
        """All three facets survive parsing of the SNMP wire octets."""
        parsed_records, findings = self.pipeline.ParseStage(self.raw_device_records)

        self.assertEqual(findings, [])
        self.assertEqual(len(parsed_records), len(self.raw_device_records))

        records_by_id = {record.record_id: record for record in parsed_records}

        tokyo_event = records_by_id["A-1"].date_time
        self.assertEqual(
            self.verifier.GetWallTimeFacet(tokyo_event),
            (2026, 3, 10, 14, 32, 5, 3),
        )
        self.assertEqual(self.verifier.GetTimeZoneFacet(tokyo_event), 9 * 60)
        self.assertEqual(
            self.verifier.GetAbsoluteInstantFacet(tokyo_event),
            decimal.Decimal("1773120725.3"),
        )
        self.assertEqual(
            tokyo_event.CopyToDateTimeStringISO8601(),
            "2026-03-10T14:32:05.3+09:00",
        )

        new_york_event = records_by_id["B-1"].date_time
        self.assertEqual(
            self.verifier.GetWallTimeFacet(new_york_event),
            (2026, 3, 10, 0, 32, 5, 3),
        )
        self.assertEqual(self.verifier.GetTimeZoneFacet(new_york_event), -5 * 60)
        self.assertEqual(
            self.verifier.GetAbsoluteInstantFacet(new_york_event),
            decimal.Decimal("1773120725.3"),
        )
        self.assertEqual(
            new_york_event.CopyToDateTimeStringISO8601(),
            "2026-03-10T00:32:05.3-05:00",
        )

        # Different wall time and time zone, identical absolute instant: the two
        # devices recorded the same moment.
        self.assertNotEqual(
            self.verifier.GetWallTimeFacet(tokyo_event),
            self.verifier.GetWallTimeFacet(new_york_event),
        )
        self.assertEqual(tokyo_event, new_york_event)

    def testParseRejectsTimezoneLessOctets(self):
        """An 8-octet local-time value cannot be placed on an absolute timeline."""
        local_only_octets = self.device_a_wire_event_1[:8]
        with self.assertRaises(ValueError):
            SNMPDateAndTimeParser.Parse(local_only_octets)

        with self.assertRaises(ValueError):
            SNMPDateAndTimeParser.Parse(b"not-a-date-and-time")

    def testJSONHandoffAndRestorePreserveEveryFacet(self):
        """The on-disk JSON handoff and its restore introduce no drift."""
        result = self._RunFaithfulHandoff()
        self.assertEqual(result["findings"], [])

        parsed_by_id = {record.record_id: record for record in result["parsed"]}
        restored_by_id = {record.record_id: record for record in result["restored"]}
        self.assertEqual(set(parsed_by_id), set(restored_by_id))

        for record_id, original_record in parsed_by_id.items():
            restored_record = restored_by_id[record_id]

            # Facet-level identity, not merely the normalized-timestamp equality
            # implemented by DateTimeValues.__eq__.
            self.assertEqual(
                self.verifier.GetWallTimeFacet(restored_record.date_time),
                self.verifier.GetWallTimeFacet(original_record.date_time),
            )
            self.assertEqual(
                self.verifier.GetTimeZoneFacet(restored_record.date_time),
                self.verifier.GetTimeZoneFacet(original_record.date_time),
            )
            self.assertEqual(
                self.verifier.GetAbsoluteInstantFacet(restored_record.date_time),
                self.verifier.GetAbsoluteInstantFacet(original_record.date_time),
            )
            self.assertEqual(
                restored_record.date_time.CopyToDateTimeStringISO8601(),
                original_record.date_time.CopyToDateTimeStringISO8601(),
            )
            self.assertEqual(restored_record.wire_octets, original_record.wire_octets)

        # The handoff document on disk is ordinary, self-describing JSON.
        with open(result["path"], "r", encoding="utf-8") as handoff_file:
            document = json.load(handoff_file)
        self.assertEqual(document["handoff_format"], "snmp-audit-handoff/1")
        serialized_a1 = next(
            entry
            for entry in document["device_audit_records"]
            if entry["record_id"] == "A-1"
        )["date_time"]
        # JSON arrays decode as lists; the element values must be identical.
        self.assertEqual(
            tuple(serialized_a1["rfc2579_date_time_tuple"]),
            (2026, 3, 10, 14, 32, 5, 3, "+", 9, 0),
        )

    def testHandoffRoundTripsThroughAnIndependentJSONDocument(self):
        """Re-parsing the raw octets after restore yields the same three facets."""
        result = self._RunFaithfulHandoff()

        for restored_record in result["restored"]:
            reparsed = SNMPDateAndTimeParser.Parse(restored_record.wire_octets)
            self.assertEqual(
                self.verifier.CompareDateTimeValues(
                    STAGE_JSON_RESTORE,
                    restored_record.record_id,
                    reparsed,
                    restored_record.date_time,
                ),
                [],
            )

    def testCorrelationUsesAbsoluteInstantsAcrossTimeZones(self):
        """Events in different device time zones correlate to the same action."""
        result = self._RunFaithfulHandoff()
        correlations = result["correlations"]
        correlations_by_event = {
            device_record.record_id: (operation, distance)
            for device_record, operation, distance in correlations
        }

        # A-1 (Tokyo) and B-1 (New York) are the same absolute instant and both
        # correlate to management operation M-1, 4.7 seconds later in UTC.
        for event_id in ("A-1", "B-1"):
            operation, distance = correlations_by_event[event_id]
            self.assertIsNotNone(operation)
            self.assertEqual(operation.operation_id, "M-1")
            self.assertEqual(distance, decimal.Decimal("4.7"))

        # A-2 is 17.1 seconds after M-2, inside the symmetric window.
        operation, distance = correlations_by_event["A-2"]
        self.assertEqual(operation.operation_id, "M-2")
        self.assertEqual(distance, decimal.Decimal("17.1"))

        # B-2 sits 50.7 seconds from M-2, outside the 30 second window, and even
        # farther from every other operation: no management operation may be
        # attached to it.
        operation, distance = correlations_by_event["B-2"]
        self.assertIsNone(operation)
        self.assertIsNone(distance)

        # M-3 has no matching device event inside the window.
        matched_operations = {
            operation.operation_id
            for _, operation, _ in correlations
            if operation is not None
        }
        self.assertNotIn("M-3", matched_operations)

    def testEventOrderingIsStableAfterHandoff(self):
        """The before/after ordering of events is preserved by the handoff."""
        result = self._RunFaithfulHandoff()
        restored_by_id = {record.record_id: record for record in result["restored"]}

        event_a1 = restored_by_id["A-1"].date_time
        event_a2 = restored_by_id["A-2"].date_time
        event_b1 = restored_by_id["B-1"].date_time
        event_b2 = restored_by_id["B-2"].date_time

        self.assertLess(event_a1, event_a2)
        self.assertLess(event_b1, event_b2)
        self.assertEqual(event_a1, event_b1)
        self.assertLess(event_b1, event_a2)

        ordering_before = [
            record.record_id
            for record in sorted(
                result["parsed"],
                key=lambda record: record.date_time._GetNormalizedTimestamp(),
            )
        ]
        ordering_after = [
            record.record_id
            for record in sorted(
                result["restored"],
                key=lambda record: record.date_time._GetNormalizedTimestamp(),
            )
        ]
        self.assertEqual(ordering_before, ordering_after)

    def testAuthenticDeviceClockResetIsNotHandoffDrift(self):
        """A real device clock change is reported as device-origin, not drift."""
        result = self._RunFaithfulHandoff()
        self.assertEqual(result["findings"], [])

        restored_by_id = {record.record_id: record for record in result["restored"]}
        clock_change = DeviceClockChangeDetector.GetClockChange(
            restored_by_id["A-2"], restored_by_id["A-3"]
        )

        self.assertIsNotNone(clock_change)
        self.assertEqual(clock_change["kind"], "clock-reset-backwards")
        self.assertEqual(clock_change["record_ids"], ("A-2", "A-3"))
        self.assertEqual(
            clock_change["instant_delta_seconds"], decimal.Decimal("-157.1")
        )
        self.assertEqual(clock_change["offset_change_minutes"], 0)
        self.assertTrue(clock_change["wall_time_changed"])

        # Both records remain individually faithful: the backward jump is in the
        # device evidence itself, not introduced by a handoff stage.
        for record_id in ("A-2", "A-3"):
            record = restored_by_id[record_id]
            self.assertEqual(
                self.verifier.CompareDateTimeValues(
                    STAGE_PARSE,
                    record.record_id,
                    SNMPDateAndTimeParser.Parse(record.wire_octets),
                    record.date_time,
                ),
                [],
            )

    def testOffsetReconfigurationWithIdenticalWallDigitsIsDeviceChange(self):
        """Unchanged wall digits plus a changed offset is a device clock change."""
        result = self._RunFaithfulHandoff()
        restored_by_id = {record.record_id: record for record in result["restored"]}

        b2 = restored_by_id["B-2"].date_time
        b3 = restored_by_id["B-3"].date_time

        # The display strings are identical...
        self.assertEqual(
            self.verifier.GetWallTimeFacet(b2),
            self.verifier.GetWallTimeFacet(b3),
        )
        # ...but the time zone and therefore the absolute instant differ.
        self.assertNotEqual(
            self.verifier.GetTimeZoneFacet(b2),
            self.verifier.GetTimeZoneFacet(b3),
        )
        self.assertNotEqual(
            self.verifier.GetAbsoluteInstantFacet(b2),
            self.verifier.GetAbsoluteInstantFacet(b3),
        )
        self.assertEqual(
            self.verifier.GetAbsoluteInstantFacet(b3)
            - self.verifier.GetAbsoluteInstantFacet(b2),
            decimal.Decimal("-3600.0"),
        )

        clock_change = DeviceClockChangeDetector.GetClockChange(
            restored_by_id["B-2"], restored_by_id["B-3"]
        )
        self.assertIsNotNone(clock_change)
        self.assertEqual(clock_change["kind"], "time-zone-reconfigured")
        self.assertEqual(clock_change["offset_change_minutes"], 60)
        self.assertFalse(clock_change["wall_time_changed"])

        # No handoff drift is attached to the offset reconfiguration.
        self.assertEqual(
            [
                finding
                for finding in result["findings"]
                if finding.record_id in ("B-2", "B-3")
            ],
            [],
        )

    def testSerializeStageDetectsTimeZoneStrippingWithUnchangedWallTime(self):
        """A tool that drops the offset is caught even though wall time matches."""
        parsed_records, parse_findings = self.pipeline.ParseStage(
            self.raw_device_records
        )
        self.assertEqual(parse_findings, [])

        faulty_records = []
        for record in parsed_records:
            faulty_record = DeviceAuditRecord(
                record.record_id,
                record.device_id,
                record.event_type,
                record.date_time,
                record.wire_octets,
            )
            tuple_value = faulty_record.date_time.CopyToSerializableDict()[
                "rfc2579_date_time_tuple"
            ]
            # Faulty handoff tool: rewrite the explicit offset to +00:00 while
            # leaving the displayed wall digits byte-for-byte intact.
            faulty_tuple = tuple_value[:7] + ("+", 0, 0)
            faulty_record.date_time = rfc2579_date_time.RFC2579DateTime(
                rfc2579_date_time_tuple=faulty_tuple
            )
            faulty_records.append(faulty_record)

        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        temporary_directory = stack.enter_context(tempfile.TemporaryDirectory())
        handoff_path = os.path.join(temporary_directory, "faulty.json")

        findings = self.pipeline.SerializeStage(
            faulty_records,
            self.management_records,
            handoff_path,
            reference_records=parsed_records,
        )
        affected = {finding.record_id for finding in findings}
        self.assertEqual(affected, {"A-1", "A-2", "A-3", "B-1", "B-2", "B-3"})

        tokyo_findings = [finding for finding in findings if finding.record_id == "A-1"]
        facets = {finding.facet for finding in tokyo_findings}
        self.assertIn(EvidenceFidelityVerifier.TIME_ZONE_FACET, facets)
        self.assertIn(EvidenceFidelityVerifier.ABSOLUTE_INSTANT_FACET, facets)
        # The wall-time facet is genuinely unchanged and must not be flagged.
        self.assertNotIn(EvidenceFidelityVerifier.WALL_TIME_FACET, facets)

        self.assertTrue(
            all(finding.stage == STAGE_JSON_SERIALIZE for finding in findings)
        )

        # The same wall digits reinterpreted as UTC land 9 hours later on the
        # absolute timeline; the finding carries the exact magnitude and
        # direction of the drift even though the displayed wall time is unchanged.
        instant_finding = next(
            finding
            for finding in tokyo_findings
            if finding.facet == EvidenceFidelityVerifier.ABSOLUTE_INSTANT_FACET
        )
        self.assertEqual(
            instant_finding.observed - instant_finding.expected,
            decimal.Decimal("32400.0"),
        )
        self.assertEqual(
            instant_finding.expected - instant_finding.observed,
            decimal.Decimal("-32400.0"),
        )

    def testRestoreStageDetectsWallTimeTampering(self):
        """A restore stage that edits wall digits is named as the drift stage."""
        parsed_records, _ = self.pipeline.ParseStage(self.raw_device_records)

        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        temporary_directory = stack.enter_context(tempfile.TemporaryDirectory())
        handoff_path = os.path.join(temporary_directory, "tampered.json")
        self.assertEqual(
            self.pipeline.SerializeStage(
                parsed_records, self.management_records, handoff_path
            ),
            [],
        )

        # A faulty receiving tool tampers with the document before restoring it.
        with open(handoff_path, "r", encoding="utf-8") as handoff_file:
            document = json.load(handoff_file)
        for entry in document["device_audit_records"]:
            if entry["record_id"] == "A-1":
                tuple_value = tuple(entry["date_time"]["rfc2579_date_time_tuple"])
                # Shift the wall-time hour from 14 to 15, keeping the offset.
                entry["date_time"]["rfc2579_date_time_tuple"] = list(
                    tuple_value[:3] + (15,) + tuple_value[4:]
                )
        with open(handoff_path, "w", encoding="utf-8") as handoff_file:
            json.dump(document, handoff_file, indent=2, sort_keys=True)

        _, _, findings = self.pipeline.RestoreStage(handoff_path, parsed_records)
        self.assertEqual(len(findings), 2)
        self.assertTrue(
            all(finding.stage == STAGE_JSON_RESTORE for finding in findings)
        )
        self.assertTrue(all(finding.record_id == "A-1" for finding in findings))
        facets = {finding.facet for finding in findings}
        self.assertEqual(
            facets,
            {
                EvidenceFidelityVerifier.WALL_TIME_FACET,
                EvidenceFidelityVerifier.ABSOLUTE_INSTANT_FACET,
            },
        )
        # The offset itself was not touched.
        self.assertNotIn(EvidenceFidelityVerifier.TIME_ZONE_FACET, facets)

    def testParseStageDetectsDecisecondTruncation(self):
        """A faulty collector truncating deciseconds is caught at the parse stage."""

        class TruncatingPipeline(AuditHandoffPipeline):
            """Pipeline variant whose parser drops the decisecond octet."""

            def ParseStage(self, raw_records):
                parsed_records = []
                findings = []
                for raw_record in raw_records:
                    wire_octets = raw_record["snmp_date_and_time"]
                    # Zero the decisecond octet (index 7), keeping every other
                    # octet, including the time zone, intact.
                    truncated = wire_octets[:7] + b"\x00" + wire_octets[8:]
                    date_time = SNMPDateAndTimeParser.Parse(truncated)
                    record = DeviceAuditRecord(
                        record_id=raw_record["record_id"],
                        device_id=raw_record["device_id"],
                        event_type=raw_record["event_type"],
                        date_time=date_time,
                        wire_octets=wire_octets,
                    )
                    parsed_records.append(record)
                    findings.extend(
                        self._verifier.VerifyParsedRecord(
                            record.record_id,
                            record.wire_octets,
                            record.date_time,
                        )
                    )
                return parsed_records, findings

        _, findings = TruncatingPipeline().ParseStage(self.raw_device_records)
        affected = {
            finding.record_id
            for finding in findings
            if finding.facet == EvidenceFidelityVerifier.WALL_TIME_FACET
        }
        # Every record whose authentic decisecond octet is non-zero is affected.
        self.assertEqual(affected, {"A-1", "A-2", "B-1", "B-2", "B-3"})
        self.assertTrue(all(finding.stage == STAGE_PARSE for finding in findings))
        # A-3 genuinely carries decisecond 0, so truncation changes none of its
        # facets: no false positive against an authentic record.
        a3_findings = [finding for finding in findings if finding.record_id == "A-3"]
        self.assertEqual(a3_findings, [])

    def testCorrelationStageDetectsOffsetDriftAndRejectsFalseCorrelation(self):
        """Offset drift at correlation time is flagged and changes the window."""
        result = self._RunFaithfulHandoff()
        restored_records = result["restored"]

        drifted_records = []
        for record in restored_records:
            drifted_record = DeviceAuditRecord(
                record.record_id,
                record.device_id,
                record.event_type,
                record.date_time,
                record.wire_octets,
            )
            if record.record_id == "B-2":
                # Faulty correlator reinterprets -05:00 as -04:00 while the wall
                # digits stay exactly the same.
                tuple_value = record.date_time.CopyToSerializableDict()[
                    "rfc2579_date_time_tuple"
                ]
                drifted_tuple = tuple_value[:7] + ("-", 4, 0)
                drifted_record.date_time = rfc2579_date_time.RFC2579DateTime(
                    rfc2579_date_time_tuple=drifted_tuple
                )
            drifted_records.append(drifted_record)

        correlations, findings = self.pipeline.CorrelateStage(
            drifted_records, result["restored_management"]
        )

        drift_findings = [
            finding
            for finding in findings
            if finding.record_id == "B-2"
            and finding.facet == EvidenceFidelityVerifier.TIME_ZONE_FACET
        ]
        self.assertEqual(len(drift_findings), 1)
        self.assertEqual(drift_findings[0].stage, STAGE_CORRELATION)

        # Without drift B-2 was already outside the window (50.7 s from M-2);
        # the one-hour offset drift pushes its instant 3600 seconds further away,
        # so the faulty correlator must not manufacture a correlation for it.
        b2_correlation = next(
            (operation, distance)
            for device_record, operation, distance in correlations
            if device_record.record_id == "B-2"
        )
        self.assertIsNone(b2_correlation[0])

        # The same drift flips the ordering against B-1, proving ordering checks
        # run on absolute instants rather than wall digits.
        drifted_b2 = next(
            record for record in drifted_records if record.record_id == "B-2"
        )
        restored_b1 = next(
            record for record in restored_records if record.record_id == "B-1"
        )
        self.assertLess(drifted_b2.date_time, restored_b1.date_time)

    def testDriftIsDistinguishedFromDeviceClockChange(self):
        """The same wall display yields either a clock change or a stage finding."""
        result = self._RunFaithfulHandoff()
        restored_by_id = {record.record_id: record for record in result["restored"]}

        # Device-origin: B-2 -> B-3 offset reconfiguration, zero tool drift.
        device_change = DeviceClockChangeDetector.GetClockChange(
            restored_by_id["B-2"], restored_by_id["B-3"]
        )
        self.assertIsNotNone(device_change)
        self.assertEqual(device_change["kind"], "time-zone-reconfigured")
        self.assertEqual(
            [
                finding
                for finding in result["findings"]
                if finding.record_id in ("B-2", "B-3")
            ],
            [],
        )

        # Tool-origin: take the authentic B-2 and let a handoff stage rewrite its
        # offset to -04:00, producing the same wall digits and instant as B-3.
        original_b2 = restored_by_id["B-2"]
        tuple_value = original_b2.date_time.CopyToSerializableDict()[
            "rfc2579_date_time_tuple"
        ]
        tool_mutated_b2 = rfc2579_date_time.RFC2579DateTime(
            rfc2579_date_time_tuple=tuple_value[:7] + ("-", 4, 0)
        )

        tool_findings = self.verifier.CompareDateTimeValues(
            STAGE_JSON_SERIALIZE,
            "B-2",
            original_b2.date_time,
            tool_mutated_b2,
        )
        self.assertEqual(len(tool_findings), 2)
        self.assertTrue(
            all(finding.stage == STAGE_JSON_SERIALIZE for finding in tool_findings)
        )
        self.assertEqual(
            {finding.facet for finding in tool_findings},
            {
                EvidenceFidelityVerifier.TIME_ZONE_FACET,
                EvidenceFidelityVerifier.ABSOLUTE_INSTANT_FACET,
            },
        )
        # The mutated tool output is numerically indistinguishable from authentic
        # record B-3; only provenance (raw octets + the stage finding) separates
        # an evidence mutation from a device clock change.
        self.assertEqual(tool_mutated_b2, restored_by_id["B-3"].date_time)
        self.assertNotEqual(original_b2.wire_octets, restored_by_id["B-3"].wire_octets)

    def testManagementRecordsRoundTripWithoutOffsetReinterpretation(self):
        """UTC management instants survive the handoff with no time zone guess."""
        result = self._RunFaithfulHandoff()
        self.assertEqual(len(result["restored_management"]), 3)

        for original, restored in zip(
            self.management_records, result["restored_management"]
        ):
            self.assertIsInstance(restored.date_time, posix_time.PosixTime)
            self.assertEqual(restored.date_time.timestamp, original.date_time.timestamp)
            self.assertEqual(
                EvidenceFidelityVerifier.GetAbsoluteInstantFacet(restored.date_time),
                EvidenceFidelityVerifier.GetAbsoluteInstantFacet(original.date_time),
            )
            self.assertIsNone(restored.date_time.time_zone_offset)

    def testOnlyCodeAndOfflineJSONArtifactsAreProduced(self):
        """The handoff writes a single JSON document inside the temp directory."""
        result = self._RunFaithfulHandoff()
        handoff_directory = os.path.dirname(result["path"])

        self.assertEqual(os.listdir(handoff_directory), ["snmp-audit-handoff.json"])
        with open(result["path"], "rb") as handoff_file:
            raw_document = handoff_file.read()
        # UTF-8 JSON only: no pickle, sockets or external side effects.
        self.assertEqual(raw_document[0:1], b"{")
        json.loads(raw_document.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
