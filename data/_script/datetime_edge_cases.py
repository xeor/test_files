#!/usr/bin/env python3
# Date and time values that break parsers and time zone handling, as JSON and CSV with a note per value.
import csv
import json
from pathlib import Path

edge = Path(__file__).resolve().parent.parent / 'edge_case'

# (value, format, valid, note)
VALUES = [
    ('2013-03-31T02:30:00', 'iso8601_local', False, 'Europe/Oslo: does not exist, clocks jump from 02:00 to 03:00 (DST start)'),
    ('2013-10-27T02:30:00', 'iso8601_local', True, 'Europe/Oslo: ambiguous, happens twice (DST end, +02:00 and +01:00)'),
    ('2013-10-27T02:30:00+02:00', 'iso8601', True, 'first 02:30 on DST end day in Europe/Oslo'),
    ('2013-10-27T02:30:00+01:00', 'iso8601', True, 'second 02:30 on DST end day in Europe/Oslo'),
    ('2016-12-31T23:59:60Z', 'iso8601', True, 'leap second; many libraries reject second 60'),
    ('1970-01-01T00:00:00Z', 'iso8601', True, 'Unix epoch, timestamp 0 (often treated as "no value")'),
    ('1969-12-31T23:59:59Z', 'iso8601', True, 'Unix timestamp -1 (error value for mktime)'),
    ('2038-01-19T03:14:07Z', 'iso8601', True, 'last second of signed 32-bit time_t (2147483647)'),
    ('2038-01-19T03:14:08Z', 'iso8601', True, 'first second after signed 32-bit time_t overflow'),
    ('2106-02-07T06:28:15Z', 'iso8601', True, 'last second of unsigned 32-bit time_t (4294967295)'),
    ('1900-02-29', 'date', False, 'does not exist (1900 not a leap year), but Excel serial 60'),
    ('2000-02-29', 'date', True, 'exists: divisible by 400'),
    ('2100-02-29', 'date', False, 'does not exist: divisible by 100, not by 400'),
    ('2013-02-30', 'date', False, 'day out of range'),
    ('2013-13-01', 'date', False, 'month out of range'),
    ('0000-01-01', 'date', True, 'year 0 exists in ISO 8601 (proleptic Gregorian, = 1 BC); Python datetime rejects it'),
    ('9999-12-31T23:59:59.999999Z', 'iso8601', True, 'maximum for many date types'),
    ('+10000-01-01', 'iso8601_expanded', True, 'expanded year with sign (ISO 8601 by agreement)'),
    ('-0044-03-15', 'iso8601_expanded', True, 'negative (BC) year'),
    ('1582-10-10', 'date', True, 'does not exist in the Julian-to-Gregorian switch (1582-10-05..14 skipped in Catholic countries)'),
    ('2013-06-24T24:00:00', 'iso8601_local', True, '24:00 = end of day (ISO 8601-1:2019 removed it)'),
    ('2013-06-24T12:00:00+14:00', 'iso8601', True, 'largest offset (Pacific/Kiritimati)'),
    ('2013-06-24T12:00:00-12:00', 'iso8601', True, 'smallest offset (Baker Island)'),
    ('2013-06-24T12:00:00+05:45', 'iso8601', True, '45-minute offset (Asia/Kathmandu)'),
    ('2013-06-24T12:00:00+13:45', 'iso8601', True, 'Pacific/Chatham daylight time'),
    ('2013-06-24T12:00:00-00:00', 'rfc3339', True, 'RFC 3339: UTC, local offset unknown'),
    ('2013-06-24T12:00:00+0200', 'iso8601_basic_offset', True, 'offset without colon'),
    ('2013-06-24 12:00:00Z', 'rfc3339', True, 'space instead of T (allowed by RFC 3339, not ISO 8601)'),
    ('2013-06-24t12:00:00z', 'rfc3339', True, 'lowercase t and z'),
    ('20130624T120000Z', 'iso8601_basic', True, 'basic format without separators'),
    ('2013-W26-1', 'iso8601_week', True, 'ISO week date = 2013-06-24'),
    ('2015-W53-7', 'iso8601_week', True, 'week 53 exists in 2015 (= 2016-01-03)'),
    ('2013-W53-1', 'iso8601_week', False, '2013 has only 52 ISO weeks'),
    ('2013-175', 'iso8601_ordinal', True, 'ordinal date, day 175 = 2013-06-24'),
    ('2013-06-24T12:00:00.123456789Z', 'iso8601', True, 'nanoseconds; truncated or rejected by microsecond types'),
    ('2013-06-24T12:00:00,5Z', 'iso8601', True, 'comma as decimal separator'),
    ('Mon, 24 Jun 2013 12:00:00 +0000', 'rfc2822', True, 'email Date header'),
    ('Mon, 24 Jun 2013 12:00:00 GMT', 'rfc7231', True, 'HTTP date'),
    ('Tue, 24 Jun 2013 12:00:00 +0000', 'rfc2822', False, 'wrong weekday (24 June 2013 was a Monday)'),
    ('Monday, 24-Jun-13 12:00:00 GMT', 'rfc850', True, 'obsolete HTTP date with two-digit year'),
    ('06/07/2013', 'ambiguous', True, 'US 7 June or European 6 July'),
    ('24.06.13', 'two_digit_year', True, 'two-digit year: 1913 or 2013'),
    ('1372075200', 'unix_seconds', True, '2013-06-24T12:00:00Z'),
    ('1372075200000', 'unix_milliseconds', True, '2013-06-24T12:00:00Z; parsed as seconds it is year 45450'),
    ('41449.5', 'excel_serial_1900', True, '2013-06-24T12:00:00 in the 1900 date system'),
    ('39987.5', 'excel_serial_1904', True, '2013-06-24T12:00:00 in the 1904 date system'),
    ('130165488000000000', 'windows_filetime', True, '2013-06-24T12:00:00Z, 100 ns ticks since 1601'),
    ('', 'empty', False, 'empty string'),
    ('0000-00-00 00:00:00', 'mysql_zero_date', False, 'MySQL zero date'),
    ('now', 'keyword', False, 'keyword accepted by some parsers (PostgreSQL, date -d)'),
    ('P1Y2M10DT2H30M', 'iso8601_duration', True, 'duration'),
    ('2013-06-24T12:00:00Z/P1D', 'iso8601_interval', True, 'interval: start and duration'),
]

items = [{'value': v, 'format': f, 'valid': ok, 'note': n} for v, f, ok, n in VALUES]
(edge / 'datetime_edge_cases.json').write_text(json.dumps(items, indent=1, ensure_ascii=False) + '\n')
with open(edge / 'datetime_edge_cases.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['value', 'format', 'valid', 'note'])
    writer.writerows(VALUES)
