"""The date and time values serializer."""

import base64
import json
import re

from dfdatetime import definitions
from dfdatetime import factory
from dfdatetime import interface

#: Type marker of a serialization handoff envelope.
HANDOFF_TYPE = "dfdatetime.DateTimeValuesHandoff"

#: Version of the serialization handoff envelope format.
HANDOFF_VERSION = 1

#: Dictionary key that identifies the handoff envelope type.
HANDOFF_TYPE_KEY = "__handoff_type__"

#: Dictionary key that identifies the handoff envelope format version.
HANDOFF_VERSION_KEY = "__handoff_version__"

#: Dictionary key that stores the precision metadata.
PRECISION_KEY = "precision"

#: Dictionary key that stores the truncated microsecond timestamp projection.
MICROSECOND_TIMESTAMP_KEY = "microsecond_timestamp"

#: Dictionary key that stores the microsecond-precision date and time string.
MICROSECOND_DATE_TIME_KEY = "microsecond_date_time"

#: Dictionary key that stores the precision of the microsecond projection.
MICROSECOND_PRECISION_KEY = "microsecond_precision"

#: Marker used to encode bytes values in JSON.
_BYTES_MARKER_KEY = "__dfdatetime_bytes__"

#: Number of fractional digits in microsecond precision.
_MICROSECOND_FRACTION_DIGITS = 6

#: Matches a date and time string that starts with YYYY-MM-DD followed by a
#: space or 'T' date and time separator.
_DATE_TIME_STRING_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]")


class _DateTimeValuesJSONEncoder(json.JSONEncoder):
    """JSON encoder that supports the bytes values used by date time objects."""

    def default(self, o):  # pylint: disable=arguments-differ
        """Encodes a bytes value as a tagged base64 object.

        Args:
          o (object): value to encode.

        Returns:
          object: JSON serializable representation of the value.
        """
        if isinstance(o, bytes):
            return {
                _BYTES_MARKER_KEY: base64.b64encode(o).decode("ascii"),
            }

        return super().default(o)


def _DecodeJSONObject(json_dict):
    """Decodes a JSON object, restoring values encoded as bytes.

    Args:
      json_dict (dict[str, object]): decoded JSON object.

    Returns:
      dict[str, object]: decoded JSON object with bytes values restored.
    """
    if len(json_dict) == 1 and _BYTES_MARKER_KEY in json_dict:
        encoded_bytes = json_dict[_BYTES_MARKER_KEY]
        if isinstance(encoded_bytes, str):
            return base64.b64decode(encoded_bytes.encode("ascii"))

    return json_dict


def _CopyDateTimeStringToMicroseconds(date_time_string):
    """Projects a date and time string to microsecond precision.

    The fractional part of the seconds is truncated to 6 digits, matching the
    truncation performed by the microsecond precision helpers. Fractional
    parts of a coarser precision are padded with trailing zeroes.

    Args:
      date_time_string (str): date and time value formatted as:
          YYYY-MM-DD hh:mm:ss[.fraction] or None.

    Returns:
      str: date and time value rendered with a 6 digit fractional part, or
          None if the string does not represent a date and time.
    """
    if not date_time_string or not _DATE_TIME_STRING_PREFIX_RE.match(date_time_string):
        return None

    if "." not in date_time_string:
        return f"{date_time_string}.{0:0{_MICROSECOND_FRACTION_DIGITS}d}"

    date_part, fraction_part = date_time_string.split(".", 1)

    fraction_digits = []
    for character in fraction_part:
        if not character.isdigit():
            break
        fraction_digits.append(character)

    fraction_digits = "".join(fraction_digits)[:_MICROSECOND_FRACTION_DIGITS].ljust(
        _MICROSECOND_FRACTION_DIGITS, "0"
    )

    return f"{date_part}.{fraction_digits}"


class Serializer:
    """Date and time values serializer."""

    @classmethod
    def ConvertDictToDateTimeValues(cls, json_dict):
        """Converts a JSON dict into a date time values object.

        This method is deprecated use ConvertJSONToDateTimeValues instead.

        The dictionary of the JSON serialized objects consists of:
        {
            '__type__': 'DateTimeValues'
            '__class_name__': 'RFC2579DateTime'
            ...
        }

        Here '__type__' indicates the object base type. In this case this should
        be 'DateTimeValues'. The rest of the elements of the dictionary make up the
        date time values object properties.

        Args:
          json_dict (dict[str, object]): JSON serialized objects.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return cls.ConvertJSONToDateTimeValues(json_dict)

    @classmethod
    def ConvertDateTimeValuesToDict(cls, date_time_values):
        """Converts a date and time values object into a JSON dictionary.

        This method is deprecated use ConvertDateTimeValuesToJSON instead.

        The resulting dictionary of the JSON serialized objects consists of:
        {
            '__type__': 'DateTimeValues'
            '__class_name__': 'RFC2579DateTime'
            ...
        }

        Here '__type__' indicates the object base type. In this case
        'DateTimeValues'. The rest of the elements of the dictionary make up the
        date and time value object properties.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          dict[str, object]: JSON serialized objects.

        Raises:
          TypeError: if object is not an instance of DateTimeValues.
        """
        if not isinstance(date_time_values, interface.DateTimeValues):
            raise TypeError

        return cls.ConvertDateTimeValuesToJSON(date_time_values)

    @classmethod
    def ConvertDateTimeValuesToJSON(cls, date_time_values):
        """Converts a date and time values object into a JSON dictionary.

        The resulting dictionary of the JSON serialized objects consists of:
        {
            '__type__': 'DateTimeValues'
            '__class_name__': 'RFC2579DateTime'
            ...
        }

        Here '__type__' indicates the object base type. In this case
        'DateTimeValues'. The rest of the elements of the dictionary make up the
        date and time value object properties.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          dict[str, object]: JSON serialized objects.
        """
        return date_time_values.CopyToSerializableDict()

    @classmethod
    def ConvertJSONToDateTimeValues(cls, json_dict):
        """Converts a JSON dict into a date time values object.

        The dictionary of the JSON serialized objects consists of:
        {
            '__type__': 'DateTimeValues'
            '__class_name__': 'RFC2579DateTime'
            ...
        }

        Here '__type__' indicates the object base type. In this case this should
        be 'DateTimeValues'. The rest of the elements of the dictionary make up the
        date time values object properties.

        Args:
          json_dict (dict[str, object]): JSON serialized objects.

        Returns:
          dfdatetime.DateTimeValues: date and time values.

        Raises:
          KeyError: If date and time values type is not supported by factory.
        """
        class_name = json_dict.get("__class_name__")
        if class_name:
            del json_dict["__class_name__"]

        # Remove the class type from the JSON dict since we cannot pass it.
        del json_dict["__type__"]

        # Remove serialization handoff envelope metadata. The 'precision'
        # entry is kept since it is a constructor argument of the date time
        # values classes.
        for key in (
            HANDOFF_TYPE_KEY,
            HANDOFF_VERSION_KEY,
            MICROSECOND_TIMESTAMP_KEY,
            MICROSECOND_DATE_TIME_KEY,
            MICROSECOND_PRECISION_KEY,
        ):
            json_dict.pop(key, None)

        if class_name not in (
            "TimeElements",
            "TimeElementsInMilliseconds",
            "TimeElementsInMicroseconds",
            "TimeElementsInNanoseconds",
        ):
            is_delta = json_dict.get("is_delta")
            if is_delta is not None:
                del json_dict["is_delta"]

        is_local_time = json_dict.get("is_local_time")
        if is_local_time is not None:
            del json_dict["is_local_time"]

        time_zone_hint = json_dict.get("time_zone_hint")
        if time_zone_hint is not None:
            del json_dict["time_zone_hint"]

        if class_name in ("InvalidTime", "Never", "NotSet"):
            string = json_dict.get("string")
            if string is not None:
                del json_dict["string"]

        if class_name in ("GolangTime", "RFC2579DateTime"):
            time_zone_offset = json_dict.get("time_zone_offset")
            if time_zone_offset is not None:
                del json_dict["time_zone_offset"]

        date_time = factory.Factory.NewDateTimeValues(class_name, **json_dict)
        if is_local_time:
            date_time.is_local_time = is_local_time
        if time_zone_hint:
            date_time.time_zone_hint = time_zone_hint

        return date_time

    @classmethod
    def ConvertDateTimeValuesToHandoffDict(cls, date_time_values):
        """Converts a date and time values object into a handoff dictionary.

        The handoff dictionary is a lossless serialization envelope intended
        for transferring date and time evidence between tools, including tools
        that only support microsecond precision. It consists of the regular
        serializable dictionary payload (the time value and all constructor
        properties), plus handoff metadata:

        {
            '__handoff_type__': 'dfdatetime.DateTimeValuesHandoff',
            '__handoff_version__': 1,
            '__class_name__': 'PosixTimeInNanoseconds',
            '__type__': 'DateTimeValues',
            'precision': '1ns',
            'timestamp': 1281643591123456789,
            'microsecond_timestamp': 1281643591123456,
            'microsecond_precision': '1us',
            'microsecond_date_time': '2010-08-12 20:06:31.123456'
        }

        The 'precision' entry preserves the precision metadata of the source
        value. The 'microsecond_*' entries form a truncated microsecond
        projection that a microsecond-only tool can consume; the full source
        value in the payload still allows returning to the original
        nanosecond evidence.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          dict[str, object]: serialization handoff dictionary.

        Raises:
          TypeError: if object is not an instance of DateTimeValues.
        """
        if not isinstance(date_time_values, interface.DateTimeValues):
            raise TypeError("Object is not an instance of DateTimeValues.")

        handoff_dict = date_time_values.CopyToSerializableDict()

        handoff_dict[HANDOFF_TYPE_KEY] = HANDOFF_TYPE
        handoff_dict[HANDOFF_VERSION_KEY] = HANDOFF_VERSION

        precision = date_time_values.precision
        if precision is not None:
            handoff_dict[PRECISION_KEY] = precision

        microsecond_timestamp = date_time_values.CopyToPosixTimestampInMicroseconds()
        if microsecond_timestamp is not None:
            handoff_dict[MICROSECOND_TIMESTAMP_KEY] = microsecond_timestamp
            handoff_dict[MICROSECOND_PRECISION_KEY] = (
                definitions.PRECISION_1_MICROSECOND
            )

        try:
            date_time_string = date_time_values.CopyToDateTimeString()
        except ValueError:
            date_time_string = None

        microsecond_date_time = _CopyDateTimeStringToMicroseconds(date_time_string)
        if microsecond_date_time is not None:
            handoff_dict[MICROSECOND_DATE_TIME_KEY] = microsecond_date_time

        return handoff_dict

    @classmethod
    def ConvertHandoffDictToDateTimeValues(cls, handoff_dict):
        """Converts a handoff dictionary into a date time values object.

        The handoff metadata keys are removed before the regular JSON
        dictionary conversion. The 'precision' metadata is passed to the date
        and time values constructor so that the precision of the source
        evidence is restored. Dictionaries without handoff metadata are also
        accepted, which allows deserializing regular serializable dictionaries.

        Args:
          handoff_dict (dict[str, object]): serialization handoff dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.

        Raises:
          TypeError: if handoff_dict is not a dictionary.
          ValueError: if the handoff type or version is unsupported.
          KeyError: If date and time values type is not supported by factory.
        """
        if not isinstance(handoff_dict, dict):
            raise TypeError("Handoff data must be a dictionary.")

        handoff_type = handoff_dict.get(HANDOFF_TYPE_KEY)
        if handoff_type is not None and handoff_type != HANDOFF_TYPE:
            raise ValueError(f"Unsupported handoff type: {handoff_type!s}.")

        handoff_version = handoff_dict.get(HANDOFF_VERSION_KEY)
        if handoff_version is not None and handoff_version != HANDOFF_VERSION:
            raise ValueError(f"Unsupported handoff version: {handoff_version!s}.")

        json_dict = dict(handoff_dict)
        for key in (
            HANDOFF_TYPE_KEY,
            HANDOFF_VERSION_KEY,
            MICROSECOND_TIMESTAMP_KEY,
            MICROSECOND_DATE_TIME_KEY,
            MICROSECOND_PRECISION_KEY,
        ):
            json_dict.pop(key, None)

        return cls.ConvertJSONToDateTimeValues(json_dict)

    @classmethod
    def ConvertDateTimeValuesToHandoffJSON(cls, date_time_values, indent=None):
        """Converts a date and time values object into a handoff JSON string.

        The JSON string is a portable serialization handoff artifact. Bytes
        values, such as the Golang time.Time timestamp, are encoded as tagged
        base64 objects and restored by ConvertHandoffJSONToDateTimeValues.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.
          indent (Optional[int]): number of spaces used for indentation in the
              JSON output, or None for compact output.

        Returns:
          str: serialization handoff JSON string.
        """
        handoff_dict = cls.ConvertDateTimeValuesToHandoffDict(date_time_values)
        return json.dumps(
            handoff_dict,
            cls=_DateTimeValuesJSONEncoder,
            ensure_ascii=False,
            indent=indent,
        )

    @classmethod
    def ConvertHandoffJSONToDateTimeValues(cls, handoff_json):
        """Converts a handoff JSON string into a date time values object.

        Args:
          handoff_json (str|bytes): serialization handoff JSON string.

        Returns:
          dfdatetime.DateTimeValues: date and time values.

        Raises:
          json.JSONDecodeError: if the JSON string is invalid.
          ValueError: if the handoff type or version is unsupported.
          KeyError: If date and time values type is not supported by factory.
        """
        handoff_dict = json.loads(handoff_json, object_hook=_DecodeJSONObject)
        return cls.ConvertHandoffDictToDateTimeValues(handoff_dict)

    @classmethod
    def SerializeHandoff(cls, date_time_values):
        """Serializes a date and time values object to a handoff JSON string.

        This is a convenience alias of
        ConvertDateTimeValuesToHandoffJSON.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          str: serialization handoff JSON string.
        """
        return cls.ConvertDateTimeValuesToHandoffJSON(date_time_values)

    @classmethod
    def DeserializeHandoff(cls, handoff_data):
        """Deserializes a handoff JSON string or dictionary.

        This is a convenience alias of
        ConvertHandoffJSONToDateTimeValues for string input and
        ConvertHandoffDictToDateTimeValues for dictionary input.

        Args:
          handoff_data (str|bytes|dict[str, object]): serialization handoff
              JSON string or dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        if isinstance(handoff_data, (str, bytes, bytearray)):
            return cls.ConvertHandoffJSONToDateTimeValues(handoff_data)

        return cls.ConvertHandoffDictToDateTimeValues(handoff_data)

    # Convenience aliases following the Serialize/Deserialize naming.
    Serialize = SerializeHandoff
    Deserialize = DeserializeHandoff

    # Explicit JSON string aliases of the handoff conversion methods.
    ConvertDateTimeValuesToJSONString = ConvertDateTimeValuesToHandoffJSON
    ConvertJSONStringToDateTimeValues = ConvertHandoffJSONToDateTimeValues

    # Short-hand aliases following the Convert...To... naming convention.
    ConvertDateTimeValuesToHandoff = ConvertDateTimeValuesToHandoffDict

    @classmethod
    def ConvertHandoffToDateTimeValues(cls, handoff_data):
        """Converts a handoff dictionary or JSON string into date time values.

        Args:
          handoff_data (str|bytes|dict[str, object]): serialization handoff
              JSON string or dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return cls.DeserializeHandoff(handoff_data)


class HandoffSerializer:
    """Date and time values serialization handoff serializer.

    This class is a named facade over the handoff functionality of
    :class:`Serializer`. It serializes date and time values into a lossless
    handoff envelope that preserves the time value, the date and time class
    and the precision metadata, together with a microsecond-precision
    projection for tools that only support microseconds.
    """

    @classmethod
    def Serialize(cls, date_time_values):
        """Serializes a date and time values object to a handoff JSON string.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          str: serialization handoff JSON string.
        """
        return Serializer.ConvertDateTimeValuesToHandoffJSON(date_time_values)

    @classmethod
    def Deserialize(cls, handoff_data):
        """Deserializes a handoff JSON string or dictionary.

        Args:
          handoff_data (str|bytes|dict[str, object]): serialization handoff
              JSON string or dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return Serializer.DeserializeHandoff(handoff_data)

    @classmethod
    def ConvertDateTimeValuesToHandoffDict(cls, date_time_values):
        """Converts a date and time values object into a handoff dictionary.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.

        Returns:
          dict[str, object]: serialization handoff dictionary.
        """
        return Serializer.ConvertDateTimeValuesToHandoffDict(date_time_values)

    @classmethod
    def ConvertHandoffDictToDateTimeValues(cls, handoff_dict):
        """Converts a handoff dictionary into a date and time values object.

        Args:
          handoff_dict (dict[str, object]): serialization handoff dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return Serializer.ConvertHandoffDictToDateTimeValues(handoff_dict)

    @classmethod
    def ConvertDateTimeValuesToHandoffJSON(cls, date_time_values, indent=None):
        """Converts a date and time values object into a handoff JSON string.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.
          indent (Optional[int]): number of spaces used for indentation in the
              JSON output, or None for compact output.

        Returns:
          str: serialization handoff JSON string.
        """
        return Serializer.ConvertDateTimeValuesToHandoffJSON(
            date_time_values, indent=indent
        )

    @classmethod
    def ConvertHandoffJSONToDateTimeValues(cls, handoff_json):
        """Converts a handoff JSON string into a date and time values object.

        Args:
          handoff_json (str|bytes): serialization handoff JSON string.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return Serializer.ConvertHandoffJSONToDateTimeValues(handoff_json)

    # Short-hand aliases following the Convert...To... naming convention.
    ConvertDateTimeValuesToHandoff = ConvertDateTimeValuesToHandoffDict

    @classmethod
    def ConvertHandoffToDateTimeValues(cls, handoff_data):
        """Converts a handoff dictionary or JSON string into date time values.

        Args:
          handoff_data (str|bytes|dict[str, object]): serialization handoff
              JSON string or dictionary.

        Returns:
          dfdatetime.DateTimeValues: date and time values.
        """
        return Serializer.ConvertHandoffToDateTimeValues(handoff_data)


def SerializeHandoff(date_time_values):
    """Serializes a date and time values object to a handoff JSON string.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.

    Returns:
      str: serialization handoff JSON string.
    """
    return Serializer.SerializeHandoff(date_time_values)


def DeserializeHandoff(handoff_data):
    """Deserializes a handoff JSON string or dictionary into date time values.

    Args:
      handoff_data (str|bytes|dict[str, object]): serialization handoff JSON
          string or dictionary.

    Returns:
      dfdatetime.DateTimeValues: date and time values.
    """
    return Serializer.DeserializeHandoff(handoff_data)
