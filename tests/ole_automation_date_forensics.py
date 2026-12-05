#!/usr/bin/env python3
"""Integration tests for forensic correlation of OLE Automation dates.

These tests model a forensic workflow in which an OLE Automation date
extracted from the metadata of a suspicious Office document is correlated
with a host audit record window of a known time zone. They encode the
evidence fidelity contract:

* the correlation conclusion (document time inside or outside the audit
  window) must be identical when derived from the raw field value, from the
  human-readable representation, and from the value restored after evidence
  serialization;
* the raw representation must remain traceable through serialization, and
  the human-readable display value must not be uniquely invertible to the
  raw evidence;
* records that only changed representation (e.g. a normalized time zone
  offset) must not be reported as tampering, while records that changed the
  actual moment in time must be detected and must not be merged away by
  format normalization.
"""

import decimal
import json
import unittest

from dfdatetime import ole_automation_date
from dfdatetime import posix_time
from dfdatetime import serializer


class OLEAutomationDateForensicCorrelationTest(unittest.TestCase):
    """Tests forensic correlation of OLE Automation dates."""

    # pylint: disable=protected-access

    # Raw OLE Automation date value as read from the document metadata,
    # representing the wall clock time 2017-11-05 11:32:00.038400.
    _DOCUMENT_TIMESTAMP = 43044.480556

    # The document was created on a host in a known time zone (UTC+1).
    _DOCUMENT_TIME_ZONE_OFFSET = 60

    # Host audit record window in the known time zone (UTC+1), which is
    # 2017-11-05 10:00:00 - 11:00:00 in UTC.
    _AUDIT_WINDOW_START = "2017-11-05 11:00:00+01:00"
    _AUDIT_WINDOW_END = "2017-11-05 12:00:00+01:00"

    def _GetAuditWindow(self):
        """Retrieves the audit record window as date time values.

        Returns:
          tuple[OLEAutomationDate, OLEAutomationDate]: audit window start
              and end.
        """
        window_start = ole_automation_date.OLEAutomationDate()
        window_start.CopyFromDateTimeString(self._AUDIT_WINDOW_START)

        window_end = ole_automation_date.OLEAutomationDate()
        window_end.CopyFromDateTimeString(self._AUDIT_WINDOW_END)

        return window_start, window_end

    def _CorrelateWithAuditWindow(self, date_time_values):
        """Correlates date and time values with the audit record window.

        Args:
          date_time_values (DateTimeValues): date and time values of the
              document.

        Returns:
          bool: True if the document time falls within the audit window.
        """
        window_start, window_end = self._GetAuditWindow()
        return window_start <= date_time_values <= window_end

    def _SerializeAndRestore(self, date_time_values):
        """Serializes date and time values to JSON and restores them.

        Args:
          date_time_values (DateTimeValues): date and time values.

        Returns:
          DateTimeValues: restored date and time values.
        """
        serializable_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            date_time_values
        )

        # Evidence is serialized to storage as JSON text and read back.
        json_string = json.dumps(serializable_dict)
        json_dict = json.loads(json_string)

        return serializer.Serializer.ConvertJSONToDateTimeValues(json_dict)

    def testCorrelationConclusionConsistentAcrossEvidenceStages(self):
        """Tests that the correlation conclusion survives all evidence stages."""
        # Stage 1: correlation on the raw field values as read from the
        # document metadata.
        document_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=self._DOCUMENT_TIME_ZONE_OFFSET,
            timestamp=self._DOCUMENT_TIMESTAMP,
        )
        raw_conclusion = self._CorrelateWithAuditWindow(document_date)
        self.assertTrue(raw_conclusion)

        # Stage 2: correlation via the human-readable representation. The
        # ISO 8601 representation must carry the time zone offset so that
        # the conclusion is preserved.
        date_time_string = document_date.CopyToDateTimeStringISO8601()
        self.assertEqual(date_time_string, "2017-11-05T11:32:00.038400+01:00")

        # The dfDateTime string parser uses a space as the date and time
        # separator, which ISO 8601 permits by mutual agreement.
        document_date_from_display = ole_automation_date.OLEAutomationDate()
        document_date_from_display.CopyFromDateTimeString(
            date_time_string.replace("T", " ")
        )

        display_conclusion = self._CorrelateWithAuditWindow(document_date_from_display)
        self.assertEqual(display_conclusion, raw_conclusion)

        # The display value is truncated to microseconds and must not shift
        # the interpreted moment by more than 1 millisecond.
        timestamp_difference = abs(
            document_date_from_display._GetNormalizedTimestamp()
            - document_date._GetNormalizedTimestamp()
        )
        self.assertLess(timestamp_difference, decimal.Decimal("0.001"))

        # Stage 3: correlation on the value restored after evidence
        # serialization.
        restored_date = self._SerializeAndRestore(document_date)

        restored_conclusion = self._CorrelateWithAuditWindow(restored_date)
        self.assertEqual(restored_conclusion, raw_conclusion)

        # The restored value must represent the same moment as the original.
        self.assertEqual(restored_date, document_date)

    def testCorrelationConclusionConsistentOutsideWindow(self):
        """Tests that a negative correlation conclusion also survives all stages."""
        # 2017-11-05 13:30:00 in UTC+1, which is 12:30:00 in UTC and outside
        # the audit window. 0.0625 days is exactly 90 minutes.
        document_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=self._DOCUMENT_TIME_ZONE_OFFSET, timestamp=43044.5625
        )
        raw_conclusion = self._CorrelateWithAuditWindow(document_date)
        self.assertFalse(raw_conclusion)

        document_date_from_display = ole_automation_date.OLEAutomationDate()
        document_date_from_display.CopyFromDateTimeString(
            document_date.CopyToDateTimeStringISO8601().replace("T", " ")
        )
        display_conclusion = self._CorrelateWithAuditWindow(document_date_from_display)
        self.assertEqual(display_conclusion, raw_conclusion)

        restored_date = self._SerializeAndRestore(document_date)
        restored_conclusion = self._CorrelateWithAuditWindow(restored_date)
        self.assertEqual(restored_conclusion, raw_conclusion)

    def testAuditWindowRepresentationDoesNotChangeConclusion(self):
        """Tests that the audit window time zone representation is irrelevant."""
        document_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=self._DOCUMENT_TIME_ZONE_OFFSET,
            timestamp=self._DOCUMENT_TIMESTAMP,
        )

        # The same audit window expressed in UTC instead of UTC+1.
        window_start_utc = ole_automation_date.OLEAutomationDate()
        window_start_utc.CopyFromDateTimeString("2017-11-05 10:00:00+00:00")
        window_end_utc = ole_automation_date.OLEAutomationDate()
        window_end_utc.CopyFromDateTimeString("2017-11-05 11:00:00+00:00")

        window_start, window_end = self._GetAuditWindow()

        # Re-encoding the window in a different time zone representation
        # must not move the window bounds by more than floating point
        # representation noise of the OLE Automation date format.
        start_difference = abs(
            window_start._GetNormalizedTimestamp()
            - window_start_utc._GetNormalizedTimestamp()
        )
        self.assertLess(start_difference, decimal.Decimal("0.001"))

        end_difference = abs(
            window_end._GetNormalizedTimestamp()
            - window_end_utc._GetNormalizedTimestamp()
        )
        self.assertLess(end_difference, decimal.Decimal("0.001"))

        # The correlation conclusion must be identical for both
        # representations of the audit window.
        utc_conclusion = window_start_utc <= document_date <= window_end_utc
        self.assertEqual(utc_conclusion, self._CorrelateWithAuditWindow(document_date))

    def testRawRepresentationPreservedBySerialization(self):
        """Tests that the raw evidence value remains traceable."""
        document_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=self._DOCUMENT_TIME_ZONE_OFFSET,
            timestamp=self._DOCUMENT_TIMESTAMP,
        )

        serializable_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            document_date
        )

        # The serialized evidence must contain the raw OLE Automation date
        # value, not a derived or normalized representation.
        self.assertEqual(serializable_dict["__class_name__"], "OLEAutomationDate")
        self.assertIsInstance(serializable_dict["timestamp"], float)
        self.assertEqual(serializable_dict["timestamp"], self._DOCUMENT_TIMESTAMP)
        self.assertEqual(
            serializable_dict["time_zone_offset"], self._DOCUMENT_TIME_ZONE_OFFSET
        )

        # After a JSON storage round trip the raw value must be recoverable
        # bit-for-bit.
        restored_date = self._SerializeAndRestore(document_date)
        self.assertEqual(restored_date.timestamp, self._DOCUMENT_TIMESTAMP)
        self.assertEqual(
            restored_date.time_zone_offset, self._DOCUMENT_TIME_ZONE_OFFSET
        )

    def testDisplayValueNotUniquelyInvertibleToRawEvidence(self):
        """Tests that the display value cannot be inverted to the raw evidence."""
        # Two distinct raw values that differ by less than one microsecond.
        first_timestamp = self._DOCUMENT_TIMESTAMP
        second_timestamp = self._DOCUMENT_TIMESTAMP + 0.00000000001
        self.assertNotEqual(first_timestamp, second_timestamp)

        first_date = ole_automation_date.OLEAutomationDate(timestamp=first_timestamp)
        second_date = ole_automation_date.OLEAutomationDate(timestamp=second_timestamp)

        # The display values are identical, hence a display value does not
        # uniquely identify the raw evidence value.
        self.assertEqual(
            first_date.CopyToDateTimeString(), second_date.CopyToDateTimeString()
        )

        # The represented moments are nonetheless distinct.
        self.assertNotEqual(first_date, second_date)

        # Parsing the display value does not reproduce the raw value.
        reparsed_date = ole_automation_date.OLEAutomationDate()
        reparsed_date.CopyFromDateTimeString(first_date.CopyToDateTimeString())
        self.assertNotEqual(reparsed_date.timestamp, first_timestamp)

        # Only the serialized raw value preserves the original evidence.
        serializable_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            first_date
        )
        self.assertEqual(serializable_dict["timestamp"], first_timestamp)

    def testRepresentationOnlyChangeIsNotTampering(self):
        """Tests that a representation-only change is not flagged as tampering."""
        # The same moment: 2017-11-05 12:00:00 in UTC+1:30, expressed with
        # and without a time zone offset. 0.0625 days is exactly 90 minutes
        # and both values are exactly representable as floating point.
        local_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=90, timestamp=43044.5
        )
        utc_date = ole_automation_date.OLEAutomationDate(timestamp=43044.4375)

        # The raw evidence fields differ.
        self.assertNotEqual(local_date.timestamp, utc_date.timestamp)
        self.assertNotEqual(local_date.time_zone_offset, utc_date.time_zone_offset)

        # The represented moments are identical, hence an instant-level
        # comparison must not report tampering.
        self.assertEqual(local_date, utc_date)
        self.assertEqual(
            local_date._GetNormalizedTimestamp(), utc_date._GetNormalizedTimestamp()
        )

        # The correlation conclusion is identical for both representations.
        self.assertEqual(
            self._CorrelateWithAuditWindow(local_date),
            self._CorrelateWithAuditWindow(utc_date),
        )

        # The same moment in a different timestamp representation (POSIX
        # time) must also compare as equal.
        posix_date = posix_time.PosixTime(timestamp=1509877800)
        self.assertEqual(local_date, posix_date)

        # The same moment parsed from a normalized string representation.
        parsed_date = ole_automation_date.OLEAutomationDate()
        parsed_date.CopyFromDateTimeString("2017-11-05 12:00:00+01:30")
        self.assertEqual(local_date, parsed_date)

    def testActualMomentChangeIsDetected(self):
        """Tests that a change of the actual moment is detected as tampering."""
        document_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=90, timestamp=43044.5
        )

        # A record shifted by 90 minutes with an unchanged representation.
        shifted_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=90, timestamp=43044.5625
        )

        self.assertNotEqual(document_date, shifted_date)

        # The real time conflict must not be merged away: the correlation
        # conclusions differ. The audit window ends at 10:30 UTC, which is
        # the moment of the original document time.
        window_start, window_end = self._GetAuditWindow()
        self.assertTrue(window_start <= document_date <= window_end)
        self.assertFalse(window_start <= shifted_date <= window_end)

    def testSameDisplayValueDifferentMomentIsNotMerged(self):
        """Tests that equal display values do not merge a real time conflict."""
        # Identical raw values with different time zone offsets produce
        # identical display values but represent moments 2 hours apart.
        first_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=60, timestamp=self._DOCUMENT_TIMESTAMP
        )
        second_date = ole_automation_date.OLEAutomationDate(
            time_zone_offset=-60, timestamp=self._DOCUMENT_TIMESTAMP
        )

        self.assertEqual(
            first_date.CopyToDateTimeString(), second_date.CopyToDateTimeString()
        )

        # Format normalization must not merge these records: the represented
        # moments are different.
        self.assertNotEqual(first_date, second_date)

        # The correlation conclusions differ, exposing the real conflict.
        self.assertNotEqual(
            self._CorrelateWithAuditWindow(first_date),
            self._CorrelateWithAuditWindow(second_date),
        )

    def testOLEDateSemanticsBeforeEpoch(self):
        """Tests OLE Automation date semantics for values before the epoch."""
        # For negative values the integral part counts the days before the
        # epoch and the fractional part is still the time of day.
        document_date = ole_automation_date.OLEAutomationDate(timestamp=-1.25)
        self.assertEqual(
            document_date.CopyToDateTimeString(), "1899-12-29 06:00:00.000000"
        )

        document_date = ole_automation_date.OLEAutomationDate(timestamp=-1.75)
        self.assertEqual(
            document_date.CopyToDateTimeString(), "1899-12-29 18:00:00.000000"
        )

        # The moment denoted by -1.25 corresponds to the POSIX timestamp
        # -2209226400.
        document_date = ole_automation_date.OLEAutomationDate(timestamp=-1.25)
        posix_date = posix_time.PosixTime(timestamp=-2209226400)
        self.assertEqual(document_date, posix_date)

        # The raw negative value survives evidence serialization.
        restored_date = self._SerializeAndRestore(document_date)
        self.assertEqual(restored_date.timestamp, -1.25)
        self.assertEqual(restored_date, document_date)

        # The display value of a whole-second pre-epoch time round-trips
        # exactly to the raw value.
        reparsed_date = ole_automation_date.OLEAutomationDate()
        reparsed_date.CopyFromDateTimeString("1899-12-29 06:00:00")
        self.assertEqual(reparsed_date.timestamp, -1.25)
        self.assertEqual(reparsed_date, document_date)


if __name__ == "__main__":
    unittest.main()
