#!/usr/bin/env python3
"""Tests for the date and time values serialization handoff."""

import json
import unittest

from dfdatetime import definitions
from dfdatetime import filetime
from dfdatetime import golang_time
from dfdatetime import handoff
from dfdatetime import posix_time
from dfdatetime import rfc2579_date_time
from dfdatetime import semantic_time
from dfdatetime import serializer
from dfdatetime import systemtime
from dfdatetime import time_elements


class HandoffSerializerTest(unittest.TestCase):
    """Tests for the date and time values serialization handoff."""

    # Two nanosecond evidence values that render identically at microsecond
    # precision: the last three nanosecond digits differ.
    _NANOSECOND_VALUE_A = 1700000000_123456123
    _NANOSECOND_VALUE_B = 1700000000_123456789

    _MICROSECOND_DATE_TIME = "2023-11-14 22:13:20.123456"
    _MICROSECOND_TIMESTAMP = 1700000000_123456

    def testConvertDateTimeValuesToHandoffDict(self):
        """Test ConvertDateTimeValuesToHandoffDict function."""
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_A
        )

        handoff_dict = handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffDict(
            date_time_object
        )

        self.assertEqual(
            handoff_dict[serializer.HANDOFF_TYPE_KEY],
            serializer.HANDOFF_TYPE,
        )
        self.assertEqual(
            handoff_dict[serializer.HANDOFF_VERSION_KEY],
            serializer.HANDOFF_VERSION,
        )
        self.assertEqual(handoff_dict["__class_name__"], "PosixTimeInNanoseconds")
        self.assertEqual(handoff_dict["__type__"], "DateTimeValues")
        self.assertEqual(
            handoff_dict[serializer.PRECISION_KEY],
            definitions.PRECISION_1_NANOSECOND,
        )
        self.assertEqual(handoff_dict["timestamp"], self._NANOSECOND_VALUE_A)
        self.assertEqual(
            handoff_dict[serializer.MICROSECOND_TIMESTAMP_KEY],
            self._MICROSECOND_TIMESTAMP,
        )
        self.assertEqual(
            handoff_dict[serializer.MICROSECOND_PRECISION_KEY],
            definitions.PRECISION_1_MICROSECOND,
        )
        self.assertEqual(
            handoff_dict[serializer.MICROSECOND_DATE_TIME_KEY],
            self._MICROSECOND_DATE_TIME,
        )

        with self.assertRaises(TypeError):
            handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffDict(
                "not a datetime"
            )

    def testMicrosecondIdenticalRecordsRemainDistinguishable(self):
        """Test records equal at microsecond display stay distinguishable."""
        date_time_object_a = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_A
        )
        date_time_object_b = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_B
        )

        # The microsecond-only view cannot distinguish the records.
        self.assertEqual(
            date_time_object_a.CopyToDateTimeString()[:26],
            date_time_object_b.CopyToDateTimeString()[:26],
        )
        self.assertEqual(
            date_time_object_a.CopyToDateTimeString()[:26],
            self._MICROSECOND_DATE_TIME,
        )

        handoff_dict_a = handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffDict(
            date_time_object_a
        )
        handoff_dict_b = handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffDict(
            date_time_object_b
        )

        # The microsecond projection is identical ...
        self.assertEqual(
            handoff_dict_a[serializer.MICROSECOND_TIMESTAMP_KEY],
            handoff_dict_b[serializer.MICROSECOND_TIMESTAMP_KEY],
        )
        self.assertEqual(
            handoff_dict_a[serializer.MICROSECOND_DATE_TIME_KEY],
            handoff_dict_b[serializer.MICROSECOND_DATE_TIME_KEY],
        )

        # ... but the lossless handoff envelopes differ in the source value.
        self.assertNotEqual(handoff_dict_a, handoff_dict_b)
        self.assertNotEqual(handoff_dict_a["timestamp"], handoff_dict_b["timestamp"])

        handoff_json_a = handoff.HandoffSerializer.Serialize(date_time_object_a)
        handoff_json_b = handoff.HandoffSerializer.Serialize(date_time_object_b)

        self.assertNotEqual(handoff_json_a, handoff_json_b)
        self.assertIn("1700000000123456123", handoff_json_a)
        self.assertIn("1700000000123456789", handoff_json_b)

        # The handoff JSON is a plain JSON document with integer source values.
        json_dict_a = json.loads(handoff_json_a)
        json_dict_b = json.loads(handoff_json_b)
        self.assertIsInstance(json_dict_a["timestamp"], int)
        self.assertNotEqual(json_dict_a["timestamp"], json_dict_b["timestamp"])

        restored_a = handoff.HandoffSerializer.Deserialize(handoff_json_a)
        restored_b = handoff.HandoffSerializer.Deserialize(handoff_json_b)

        self.assertIsInstance(restored_a, posix_time.PosixTimeInNanoseconds)
        self.assertIsInstance(restored_b, posix_time.PosixTimeInNanoseconds)
        self.assertEqual(restored_a.timestamp, self._NANOSECOND_VALUE_A)
        self.assertEqual(restored_b.timestamp, self._NANOSECOND_VALUE_B)
        self.assertEqual(restored_a.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(restored_b.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(restored_a, date_time_object_a)
        self.assertEqual(restored_b, date_time_object_b)
        self.assertNotEqual(restored_a, restored_b)

    def testHandoffDictRoundTripPreservesClassValueAndPrecision(self):
        """Test handoff dictionary round-trip preserves all metadata."""
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_B
        )

        handoff_dict = handoff.ConvertDateTimeValuesToHandoffDict(date_time_object)
        restored_object = handoff.ConvertHandoffDictToDateTimeValues(handoff_dict)

        self.assertIsInstance(restored_object, posix_time.PosixTimeInNanoseconds)
        self.assertEqual(restored_object.timestamp, self._NANOSECOND_VALUE_B)
        self.assertEqual(restored_object.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(restored_object, date_time_object)

        # The handoff decoder also accepts a regular serializable dictionary.
        plain_dict = date_time_object.CopyToSerializableDict()
        restored_from_plain = serializer.Serializer.ConvertHandoffDictToDateTimeValues(
            plain_dict
        )
        self.assertEqual(restored_from_plain, date_time_object)

        with self.assertRaises(TypeError):
            serializer.Serializer.ConvertHandoffDictToDateTimeValues("not a dict")

        with self.assertRaises(ValueError):
            serializer.Serializer.ConvertHandoffDictToDateTimeValues(
                {"__handoff_type__": "unsupported", "__type__": "DateTimeValues"}
            )

        with self.assertRaises(ValueError):
            serializer.Serializer.ConvertHandoffDictToDateTimeValues(
                {
                    "__handoff_type__": serializer.HANDOFF_TYPE,
                    "__handoff_version__": 99,
                    "__type__": "DateTimeValues",
                }
            )

    def testHandoffEnvelopeCompatibleWithLegacySerializer(self):
        """Test handoff envelopes can be decoded by the legacy serializer."""
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_A
        )

        handoff_dict = handoff.ConvertDateTimeValuesToHandoffDict(date_time_object)

        # The legacy dictionary converter tolerates the handoff metadata keys
        # and restores the precision metadata passed as a constructor argument.
        restored_from_dict = serializer.Serializer.ConvertJSONToDateTimeValues(
            dict(handoff_dict)
        )
        self.assertIsInstance(restored_from_dict, posix_time.PosixTimeInNanoseconds)
        self.assertEqual(restored_from_dict.timestamp, self._NANOSECOND_VALUE_A)
        self.assertEqual(
            restored_from_dict.precision, definitions.PRECISION_1_NANOSECOND
        )
        self.assertEqual(restored_from_dict, date_time_object)

        # A handoff JSON document parsed with the standard json module can
        # likewise be fed to the legacy dictionary converter.
        handoff_json = handoff.SerializeDateTimeValues(date_time_object)
        json_dict = json.loads(handoff_json)
        restored_from_json = serializer.Serializer.ConvertJSONToDateTimeValues(
            json_dict
        )
        self.assertEqual(restored_from_json, date_time_object)

    def testPrecisionMetadataRoundTrip(self):
        """Test explicit precision metadata survives the handoff round-trip."""
        # The carrier stores nanoseconds but the source evidence precision is
        # microseconds. The precision metadata must not be silently reset.
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_B,
            precision=definitions.PRECISION_1_MICROSECOND,
        )

        handoff_dict = handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffDict(
            date_time_object
        )
        self.assertEqual(handoff_dict["precision"], definitions.PRECISION_1_MICROSECOND)

        restored_object = handoff.HandoffSerializer.Deserialize(
            handoff.HandoffSerializer.Serialize(date_time_object)
        )

        self.assertIsInstance(restored_object, posix_time.PosixTimeInNanoseconds)
        self.assertEqual(restored_object.precision, definitions.PRECISION_1_MICROSECOND)
        self.assertEqual(restored_object.timestamp, self._NANOSECOND_VALUE_B)

    def testTimeElementsInNanosecondsDistinguishable(self):
        """Test nanosecond time elements with equal microsecond display."""
        tuple_a = (2010, 8, 12, 20, 6, 31, 429876123)
        tuple_b = (2010, 8, 12, 20, 6, 31, 429876789)

        date_time_object_a = time_elements.TimeElementsInNanoseconds(
            time_elements_tuple=tuple_a
        )
        date_time_object_b = time_elements.TimeElementsInNanoseconds(
            time_elements_tuple=tuple_b
        )

        self.assertEqual(
            date_time_object_a.CopyToDateTimeString()[:26],
            "2010-08-12 20:06:31.429876",
        )
        self.assertEqual(
            date_time_object_b.CopyToDateTimeString()[:26],
            "2010-08-12 20:06:31.429876",
        )

        handoff_json_a = handoff.SerializeDateTimeValues(date_time_object_a)
        handoff_json_b = handoff.SerializeDateTimeValues(date_time_object_b)

        self.assertNotEqual(handoff_json_a, handoff_json_b)

        restored_a = handoff.DeserializeDateTimeValues(handoff_json_a)
        restored_b = handoff.DeserializeDateTimeValues(handoff_json_b)

        self.assertIsInstance(restored_a, time_elements.TimeElementsInNanoseconds)
        self.assertIsInstance(restored_b, time_elements.TimeElementsInNanoseconds)
        self.assertEqual(restored_a.nanoseconds, 429876123)
        self.assertEqual(restored_b.nanoseconds, 429876789)
        self.assertEqual(restored_a.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(restored_b.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(restored_a, date_time_object_a)
        self.assertEqual(restored_b, date_time_object_b)
        self.assertNotEqual(restored_a, restored_b)

    def testLocalTimeAndTimeZoneHintRoundTrip(self):
        """Test local time flag and time zone hint survive the handoff."""
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_A
        )
        date_time_object.is_local_time = True
        date_time_object.time_zone_hint = "Europe/Amsterdam"

        restored_object = handoff.DeserializeDateTimeValues(
            handoff.SerializeDateTimeValues(date_time_object)
        )

        self.assertTrue(restored_object.is_local_time)
        self.assertEqual(restored_object.time_zone_hint, "Europe/Amsterdam")
        self.assertEqual(restored_object, date_time_object)

    def testHandoffRoundTripForRepresentativeTypes(self):
        """Test handoff round-trip for the supported date time value types."""
        golang_timestamp = bytes.fromhex("01000000000000000200000003ffff")

        test_objects = [
            posix_time.PosixTime(timestamp=1281643591),
            posix_time.PosixTimeInMilliseconds(timestamp=1281643591234),
            posix_time.PosixTimeInMicroseconds(timestamp=1281643591234567),
            posix_time.PosixTimeInNanoseconds(timestamp=1281643591234567890),
            time_elements.TimeElements(
                is_delta=True,
                time_elements_tuple=(2010, 8, 12, 20, 6, 31),
            ),
            time_elements.TimeElementsInMilliseconds(
                time_elements_tuple=(2010, 8, 12, 20, 6, 31, 546)
            ),
            time_elements.TimeElementsInMicroseconds(
                time_elements_tuple=(2010, 8, 12, 20, 6, 31, 429876)
            ),
            time_elements.TimeElementsInNanoseconds(
                time_elements_tuple=(2010, 8, 12, 20, 6, 31, 429876543)
            ),
            filetime.Filetime(timestamp=128164359123456789),
            systemtime.Systemtime(system_time_tuple=(2010, 8, 4, 12, 20, 6, 31, 142)),
            rfc2579_date_time.RFC2579DateTime(
                rfc2579_date_time_tuple=(2010, 8, 12, 20, 6, 31, 6, "+", 2, 0)
            ),
            golang_time.GolangTime(golang_timestamp=golang_timestamp),
            semantic_time.Never(),
            semantic_time.NotSet(),
            semantic_time.InvalidTime(),
        ]

        for date_time_object in test_objects:
            with self.subTest(class_name=type(date_time_object).__name__):
                handoff_json = handoff.SerializeDateTimeValues(date_time_object)

                # The handoff artifact must be valid JSON.
                json.loads(handoff_json)

                restored_object = handoff.DeserializeDateTimeValues(handoff_json)

                self.assertIsInstance(restored_object, type(date_time_object))
                self.assertEqual(restored_object, date_time_object)
                self.assertEqual(restored_object.precision, date_time_object.precision)

        # Bytes payloads are restored with their original type and value.
        golang_object = golang_time.GolangTime(golang_timestamp=golang_timestamp)
        restored_golang = handoff.DeserializeDateTimeValues(
            handoff.SerializeDateTimeValues(golang_object)
        )
        self.assertIsInstance(restored_golang.golang_timestamp, bytes)
        self.assertEqual(restored_golang.golang_timestamp, golang_timestamp)

    def testSerializerAliases(self):
        """Test Serializer and HandoffSerializer alias entry points."""
        date_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=self._NANOSECOND_VALUE_A
        )

        handoff_json = serializer.Serializer.Serialize(date_time_object)
        self.assertIsInstance(handoff_json, str)

        restored_object = serializer.Serializer.Deserialize(handoff_json)
        self.assertEqual(restored_object, date_time_object)

        handoff_dict = serializer.Serializer.ConvertDateTimeValuesToHandoffDict(
            date_time_object
        )
        restored_from_dict = serializer.Serializer.Deserialize(handoff_dict)
        self.assertEqual(restored_from_dict, date_time_object)

        json_string = serializer.Serializer.ConvertDateTimeValuesToJSONString(
            date_time_object
        )
        restored_from_json_string = (
            serializer.Serializer.ConvertJSONStringToDateTimeValues(json_string)
        )
        self.assertEqual(restored_from_json_string, date_time_object)

        # The handoff module exposes the same functionality through the
        # HandoffSerializer class and module-level convenience functions.
        self.assertEqual(
            handoff.HandoffSerializer.Serialize(date_time_object),
            handoff.SerializeHandoff(date_time_object),
        )
        restored_via_alias = handoff.DeserializeHandoff(handoff_json)
        self.assertEqual(restored_via_alias, date_time_object)

        indented_json = handoff.HandoffSerializer.ConvertDateTimeValuesToHandoffJSON(
            date_time_object, indent=2
        )
        self.assertIn("\n  ", indented_json)
        self.assertEqual(
            handoff.HandoffSerializer.ConvertHandoffJSONToDateTimeValues(indented_json),
            date_time_object,
        )

    def testInvalidHandoffJSONRaises(self):
        """Test deserializing invalid handoff JSON raises."""
        with self.assertRaises(json.JSONDecodeError):
            handoff.DeserializeDateTimeValues("{not valid json")

    def testMicrosecondProjectionTruncation(self):
        """Test the microsecond projection truncates and pads fractions."""
        # Nanosecond fraction truncated to 6 digits.
        date_time_object = time_elements.TimeElementsInNanoseconds(
            time_elements_tuple=(2010, 8, 12, 20, 6, 31, 429876543)
        )
        handoff_dict = handoff.ConvertDateTimeValuesToHandoffDict(date_time_object)
        self.assertEqual(
            handoff_dict[serializer.MICROSECOND_DATE_TIME_KEY],
            "2010-08-12 20:06:31.429876",
        )

        # Millisecond fraction is padded with zeroes to microsecond width.
        millisecond_object = time_elements.TimeElementsInMilliseconds(
            time_elements_tuple=(2010, 8, 12, 20, 6, 31, 546)
        )
        handoff_dict = handoff.ConvertDateTimeValuesToHandoffDict(millisecond_object)
        self.assertEqual(
            handoff_dict[serializer.MICROSECOND_DATE_TIME_KEY],
            "2010-08-12 20:06:31.546000",
        )

        # A semantic time has no date and time projection.
        never_object = semantic_time.Never()
        handoff_dict = handoff.ConvertDateTimeValuesToHandoffDict(never_object)
        self.assertNotIn(serializer.MICROSECOND_DATE_TIME_KEY, handoff_dict)
        self.assertNotIn(serializer.MICROSECOND_TIMESTAMP_KEY, handoff_dict)


if __name__ == "__main__":
    unittest.main()
