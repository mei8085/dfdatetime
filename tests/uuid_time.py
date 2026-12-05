#!/usr/bin/env python3
"""Tests for the UUID version 1 time implementation."""

import decimal
import uuid
import unittest

from dfdatetime import posix_time
from dfdatetime import serializer
from dfdatetime import uuid_time


class UUIDTimeEpochTEst(unittest.TestCase):
    """Tests for the UUID version 1 time time epoch."""

    def testInitialize(self):
        """Tests the __init__ function."""
        uuid_time_epoch = uuid_time.UUIDTimeEpoch()
        self.assertIsNotNone(uuid_time_epoch)


class UUIDTimeTest(unittest.TestCase):
    """Tests for the UUID version 1 timestamp."""

    # pylint: disable=protected-access

    def testInitialize(self):
        """Tests the initialization function."""
        uuid_time_object = uuid_time.UUIDTime()
        self.assertIsNotNone(uuid_time_object)

        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)
        self.assertIsNotNone(uuid_time_object)
        expected_timestamp = 135564234616544084
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertIsNone(uuid_time_object.uuid)

        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(timestamp=0x1FFFFFFFFFFFFFFF)

        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(timestamp=-1)

    def testInitializeFromUUID(self):
        """Tests the initialization function with a complete UUID value."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        expected_timestamp = 135564234616544084

        uuid_time_object = uuid_time.UUIDTime(uuid=uuid_object)
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        # A canonical string and the 16 byte binary value represent the same
        # UUID and therefore the same moment in time.
        uuid_time_from_string = uuid_time.UUIDTime(uuid=str(uuid_object))
        self.assertEqual(uuid_time_from_string.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_from_string.uuid, uuid_object)
        self.assertEqual(
            uuid_time_from_string._GetNormalizedTimestamp(),
            uuid_time_object._GetNormalizedTimestamp(),
        )

        uuid_time_from_bytes = uuid_time.UUIDTime(uuid=uuid_object.bytes)
        self.assertEqual(uuid_time_from_bytes.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_from_bytes.uuid, uuid_object)
        self.assertEqual(
            uuid_time_from_bytes._GetNormalizedTimestamp(),
            uuid_time_object._GetNormalizedTimestamp(),
        )

        # An explicit matching timestamp is accepted.
        uuid_time_object = uuid_time.UUIDTime(
            timestamp=expected_timestamp, uuid=uuid_object
        )
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        # A timestamp that does not match the UUID is rejected.
        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(timestamp=1, uuid=uuid_object)

        # Non version 1 UUIDs do not contain time evidence.
        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(uuid=uuid.UUID(int=0))

        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(uuid=uuid.uuid4())

        # Malformed text and binary values are rejected.
        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(uuid="not-a-uuid")

        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(uuid=b"\x00" * 15)

        with self.assertRaises(ValueError):
            uuid_time.UUIDTime(uuid=12345)

        # uuid=None is equivalent to not providing a UUID value.
        uuid_time_object = uuid_time.UUIDTime(uuid=None)
        self.assertIsNone(uuid_time_object.uuid)
        self.assertIsNone(uuid_time_object.timestamp)

    def testProperties(self):
        """Tests the properties."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)
        self.assertEqual(uuid_time_object.timestamp, 0x1E19EF400911B54)
        self.assertIsNone(uuid_time_object.uuid)

        uuid_time_object = uuid_time.UUIDTime(uuid=uuid_object)
        self.assertEqual(uuid_time_object.timestamp, 0x1E19EF400911B54)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        uuid_time_object = uuid_time.UUIDTime()
        self.assertIsNone(uuid_time_object.timestamp)
        self.assertIsNone(uuid_time_object.uuid)

    def testGetNormalizedTimestamp(self):
        """Tests the _GetNormalizedTimestamp function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertEqual(normalized_timestamp, decimal.Decimal("1337130661.6544084"))

        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(
            time_zone_offset=60, timestamp=uuid_object.time
        )
        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertEqual(normalized_timestamp, decimal.Decimal("1337127061.6544084"))

        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)
        uuid_time_object.time_zone_offset = 60

        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertEqual(normalized_timestamp, decimal.Decimal("1337127061.6544084"))

        uuid_time_object = uuid_time.UUIDTime()
        uuid_time_object._timestamp = 0x1FFFFFFFFFFFFFFF

        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertIsNone(normalized_timestamp)

        uuid_time_object = uuid_time.UUIDTime()
        uuid_time_object._timestamp = -1

        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertIsNone(normalized_timestamp)

        uuid_time_object = uuid_time.UUIDTime()

        normalized_timestamp = uuid_time_object._GetNormalizedTimestamp()
        self.assertIsNone(normalized_timestamp)

    def testCopyFromDateTimeString(self):
        """Tests the CopyFromDateTimeString function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(uuid=uuid_object)

        uuid_time_object.CopyFromDateTimeString("2013-08-01")
        self.assertEqual(uuid_time_object._timestamp, 135946080000000000)
        self.assertEqual(uuid_time_object._time_zone_offset, None)
        self.assertIsNone(uuid_time_object.uuid)

        uuid_time_object.CopyFromDateTimeString("2013-08-01 15:25:28")
        self.assertEqual(uuid_time_object._timestamp, 135946635280000000)
        self.assertEqual(uuid_time_object._time_zone_offset, None)

        uuid_time_object.CopyFromDateTimeString("2013-08-01 15:25:28.546875")
        self.assertEqual(uuid_time_object._timestamp, 135946635285468750)
        self.assertEqual(uuid_time_object._time_zone_offset, None)

        uuid_time_object.CopyFromDateTimeString("2013-08-01 15:25:28.546875-01:00")
        self.assertEqual(uuid_time_object._timestamp, 135946635285468750)
        self.assertEqual(uuid_time_object._time_zone_offset, -60)

        uuid_time_object.CopyFromDateTimeString("2013-08-01 15:25:28.546875+01:00")
        self.assertEqual(uuid_time_object._timestamp, 135946635285468750)
        self.assertEqual(uuid_time_object._time_zone_offset, 60)

        uuid_time_object.CopyFromDateTimeString("1582-10-16 00:00:00")
        self.assertEqual(uuid_time_object._timestamp, 864000000000)
        self.assertEqual(uuid_time_object._time_zone_offset, None)

        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromDateTimeString("1570-01-02 00:00:00")

    def testCopyFromUUID(self):
        """Tests the CopyFromUUID function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        expected_timestamp = 135564234616544084
        uuid_time_object = uuid_time.UUIDTime()

        uuid_time_object.CopyFromUUID(uuid_object)
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)
        self.assertIsNone(uuid_time_object.time_zone_offset)

        # The canonical string and binary representations yield the same value.
        uuid_time_object.CopyFromUUID(str(uuid_object))
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        uuid_time_object.CopyFromUUID(uuid_object.bytes)
        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        # A failed copy must not leave the previous time evidence exposed as
        # a changed or partially updated value.
        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromUUID(uuid.uuid4())

        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)
        self.assertEqual(
            uuid_time_object.CopyToDateTimeString(),
            "2012-05-16 01:11:01.6544084",
        )

        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromUUID("not-a-uuid")

        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromUUID(b"\x00" * 15)

        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromUUID(uuid.UUID(int=0))

        with self.assertRaises(ValueError):
            uuid_time_object.CopyFromUUID(12345)

        self.assertEqual(uuid_time_object.timestamp, expected_timestamp)
        self.assertEqual(uuid_time_object.uuid, uuid_object)

        # A successful copy replaces the previous time evidence.
        other_uuid_object = uuid.UUID("ffffffff-ffff-1fff-8000-000000000000")
        uuid_time_object.CopyFromUUID(other_uuid_object)
        self.assertEqual(uuid_time_object.timestamp, other_uuid_object.time)
        self.assertEqual(uuid_time_object.uuid, other_uuid_object)

    def testCopyToDateTimeString(self):
        """Tests the CopyToDateTimeString function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        date_time_string = uuid_time_object.CopyToDateTimeString()
        self.assertEqual(date_time_string, "2012-05-16 01:11:01.6544084")

        uuid_time_object = uuid_time.UUIDTime(timestamp=13824000000000)

        date_time_string = uuid_time_object.CopyToDateTimeString()
        self.assertEqual(date_time_string, "1582-10-31 00:00:00.0000000")

        uuid_time_object = uuid_time.UUIDTime()

        date_time_string = uuid_time_object.CopyToDateTimeString()
        self.assertIsNone(date_time_string)

    def testCopyToDateTimeStringISO8601(self):
        """Tests the CopyToDateTimeStringISO8601 function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        date_time_string = uuid_time_object.CopyToDateTimeStringISO8601()
        self.assertEqual(date_time_string, "2012-05-16T01:11:01.6544084+00:00")

    def testCopyToSerializableDict(self):
        """Test the CopyToSerializableDict function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        expected_serializable_dict = {
            "__class_name__": "UUIDTime",
            "__type__": "DateTimeValues",
            "timestamp": 135564234616544084,
        }
        serializable_dict = uuid_time_object.CopyToSerializableDict()
        self.assertEqual(serializable_dict, expected_serializable_dict)

        # When constructed from a complete UUID the original identifier is
        # preserved in the serializable dictionary.
        uuid_time_object = uuid_time.UUIDTime(uuid=uuid_object)

        expected_serializable_dict = {
            "__class_name__": "UUIDTime",
            "__type__": "DateTimeValues",
            "timestamp": 135564234616544084,
            "uuid": "00911b54-9ef4-11e1-be53-525400123456",
        }
        serializable_dict = uuid_time_object.CopyToSerializableDict()
        self.assertEqual(serializable_dict, expected_serializable_dict)

    def testSerializationRoundTrip(self):
        """Tests the date time value survives serialization and restoration."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(time_zone_offset=60, uuid=uuid_object)

        serializable_dict = uuid_time_object.CopyToSerializableDict()
        restored_time_object = serializer.Serializer.ConvertDictToDateTimeValues(
            dict(serializable_dict)
        )

        self.assertEqual(restored_time_object, uuid_time_object)
        self.assertEqual(restored_time_object.timestamp, uuid_object.time)
        self.assertEqual(restored_time_object.uuid, uuid_object)
        self.assertEqual(
            restored_time_object.CopyToDateTimeString(),
            uuid_time_object.CopyToDateTimeString(),
        )
        self.assertEqual(
            restored_time_object.CopyToDateTimeStringISO8601(),
            "2012-05-16T01:11:01.6544084+01:00",
        )
        self.assertEqual(restored_time_object.time_zone_offset, 60)
        self.assertEqual(restored_time_object.precision, "100ns")

    def testOrdering(self):
        """Tests ordering is determined by the complete UUID timestamp."""
        # A later full UUID timestamp can have a smaller time_low field when
        # the field wraps around. Ordering must follow the full 60 bit timestamp
        # rather than any individual UUID field.
        node = 0x525400123456
        earlier_uuid_object = uuid.UUID(
            fields=(0xFFFFFFFF, 0x9EF4, 0x11E1, 0xBE, 0x53, node)
        )
        later_uuid_object = uuid.UUID(
            fields=(0x00000000, 0x9EF5, 0x11E1, 0xBE, 0x53, node)
        )
        self.assertGreater(earlier_uuid_object.time_low, later_uuid_object.time_low)
        self.assertLess(earlier_uuid_object.time, later_uuid_object.time)

        earlier_time_object = uuid_time.UUIDTime(uuid=earlier_uuid_object)
        later_time_object = uuid_time.UUIDTime(uuid=later_uuid_object)
        self.assertLess(earlier_time_object, later_time_object)
        self.assertGreater(later_time_object, earlier_time_object)
        self.assertEqual(
            sorted([later_time_object, earlier_time_object]),
            [earlier_time_object, later_time_object],
        )

        # Adjacent 100 nanosecond ticks remain strictly ordered even though
        # they share the same displayed second.
        neighbor_uuid_object = uuid.UUID(
            fields=(0xFFFFFFFE, 0x9EF4, 0x11E1, 0xBE, 0x53, node)
        )
        neighbor_time_object = uuid_time.UUIDTime(uuid=neighbor_uuid_object)
        self.assertEqual(
            earlier_time_object.CopyToDateTimeString().split(".")[0],
            neighbor_time_object.CopyToDateTimeString().split(".")[0],
        )
        self.assertGreater(earlier_time_object, neighbor_time_object)

        # The full timestamp merges and sorts correctly against another time
        # source at a different display precision.
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)
        posix_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=1337130661654408400
        )
        self.assertEqual(uuid_time_object, posix_time_object)

        earlier_posix_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=1337130661654408399
        )
        later_posix_time_object = posix_time.PosixTimeInNanoseconds(
            timestamp=1337130661654408401
        )
        self.assertEqual(
            sorted(
                [
                    later_posix_time_object,
                    uuid_time_object,
                    earlier_posix_time_object,
                ]
            ),
            [
                earlier_posix_time_object,
                uuid_time_object,
                later_posix_time_object,
            ],
        )

    def testGetDate(self):
        """Tests the GetDate function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        date_tuple = uuid_time_object.GetDate()
        self.assertEqual(date_tuple, (2012, 5, 16))

        uuid_time_object = uuid_time.UUIDTime()

        date_tuple = uuid_time_object.GetDate()
        self.assertEqual(date_tuple, (None, None, None))

    def testGetDateWithTimeOfDay(self):
        """Tests the GetDateWithTimeOfDay function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        date_with_time_of_day_tuple = uuid_time_object.GetDateWithTimeOfDay()
        self.assertEqual(date_with_time_of_day_tuple, (2012, 5, 16, 1, 11, 1))

        uuid_time_object = uuid_time.UUIDTime()

        date_with_time_of_day_tuple = uuid_time_object.GetDateWithTimeOfDay()
        self.assertEqual(
            date_with_time_of_day_tuple, (None, None, None, None, None, None)
        )

    def testGetTimeOfDay(self):
        """Tests the GetTimeOfDay function."""
        uuid_object = uuid.UUID("00911b54-9ef4-11e1-be53-525400123456")
        uuid_time_object = uuid_time.UUIDTime(timestamp=uuid_object.time)

        time_of_day_tuple = uuid_time_object.GetTimeOfDay()
        self.assertEqual(time_of_day_tuple, (1, 11, 1))

        uuid_time_object = uuid_time.UUIDTime()

        time_of_day_tuple = uuid_time_object.GetTimeOfDay()
        self.assertEqual(time_of_day_tuple, (None, None, None))


if __name__ == "__main__":
    unittest.main()
