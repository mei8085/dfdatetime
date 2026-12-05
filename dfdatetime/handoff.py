"""Date and time values serialization handoff.

The handoff serializer provides a lossless, portable envelope for transferring
date and time evidence between tools. This is especially relevant for forensic
timestamps that originate at nanosecond precision but are handed to a tool
that only supports microseconds: the handoff envelope carries both the
microsecond-precision projection consumed by the legacy tool and the complete
source value, time class and precision metadata needed to restore the
original nanosecond evidence.

The handoff dictionary is a flat extension of the regular
``DateTimeValues.CopyToSerializableDict()`` payload and adds:

* ``__handoff_type__``: handoff envelope type marker;
* ``__handoff_version__``: handoff envelope format version;
* ``precision``: precision metadata of the source value, such as ``"1ns"``;
* ``microsecond_timestamp``: truncated microsecond POSIX projection;
* ``microsecond_precision``: ``"1us"``;
* ``microsecond_date_time``: microsecond-precision date and time string.

Two source values that render identically at microsecond precision but have
different nanosecond source values produce different handoff envelopes and
are restored as distinct date and time values.
"""

from dfdatetime import serializer

#: Type marker of a serialization handoff envelope.
HANDOFF_TYPE = serializer.HANDOFF_TYPE

#: Version of the serialization handoff envelope format.
HANDOFF_VERSION = serializer.HANDOFF_VERSION


#: Canonical handoff serializer, also available as
#: :class:`dfdatetime.serializer.HandoffSerializer`.
HandoffSerializer = serializer.HandoffSerializer

#: Alias for callers that prefer an envelope-style class name.
DateTimeValuesHandoff = HandoffSerializer

#: Alias for callers that prefer a short class name.
DateTimeHandoff = HandoffSerializer

#: Alias for callers that prefer a short class name.
Handoff = HandoffSerializer


def SerializeDateTimeValues(date_time_values):
    """Serializes a date and time values object to a handoff JSON string.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.

    Returns:
      str: serialization handoff JSON string.
    """
    return HandoffSerializer.Serialize(date_time_values)


def DeserializeDateTimeValues(handoff_data):
    """Deserializes a handoff JSON string or dictionary into date time values.

    Args:
      handoff_data (str|bytes|dict[str, object]): serialization handoff JSON
          string or dictionary.

    Returns:
      dfdatetime.DateTimeValues: date and time values.
    """
    return HandoffSerializer.Deserialize(handoff_data)


def ConvertDateTimeValuesToHandoffDict(date_time_values):
    """Converts a date and time values object into a handoff dictionary.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.

    Returns:
      dict[str, object]: serialization handoff dictionary.
    """
    return HandoffSerializer.ConvertDateTimeValuesToHandoffDict(date_time_values)


def ConvertHandoffDictToDateTimeValues(handoff_dict):
    """Converts a handoff dictionary into a date and time values object.

    Args:
      handoff_dict (dict[str, object]): serialization handoff dictionary.

    Returns:
      dfdatetime.DateTimeValues: date and time values.
    """
    return HandoffSerializer.ConvertHandoffDictToDateTimeValues(handoff_dict)


def SerializeHandoff(date_time_values):
    """Serializes a date and time values object to a handoff JSON string.

    This is a convenience alias of SerializeDateTimeValues.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.

    Returns:
      str: serialization handoff JSON string.
    """
    return SerializeDateTimeValues(date_time_values)


def DeserializeHandoff(handoff_data):
    """Deserializes a handoff JSON string or dictionary into date time values.

    This is a convenience alias of DeserializeDateTimeValues.

    Args:
      handoff_data (str|bytes|dict[str, object]): serialization handoff JSON
          string or dictionary.

    Returns:
      dfdatetime.DateTimeValues: date and time values.
    """
    return DeserializeDateTimeValues(handoff_data)
