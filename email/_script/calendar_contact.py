#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["icalendar==7.3.3", "recurring-ical-events==3.10.3", "vobject==0.9.13"]
# ///
# iCalendar and vCard edge cases in calendar_contact/edge_case/: recurrence explosions and RRULE semantics, DST gaps and
# overlaps, odd time zones, broken structure, folding and escaping, hostile content (canary URLs under test-files.example),
# iTIP methods, jCal/xCal, vCalendar 1.0; vCard 2.1/3.0/4.0 edge cases, huge PHOTO, jCard/xCard, LDIF and CSV exports.
# Every file is checked by icalendar, recurring-ical-events (occurrences in 2026, capped) and vobject, each in its own process
# with a timeout; results in edge_case/expected.json.
import base64
import hashlib
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

root = Path(__file__).resolve().parent.parent
out = root / 'calendar_contact' / 'edge_case'
BOMB_PNG = root.parent / 'image' / 'edge_case' / 'decompression_bomb_50000x50000.png'
CANARY = 'https://test-files.example/canary'
STAMP = 'DTSTAMP:20260101T000000Z'
OCCURRENCE_CAP = 100000
TIMEOUT = 30
files = {}

OSLO = '''BEGIN:VTIMEZONE
TZID:Europe/Oslo
BEGIN:STANDARD
DTSTART:19701025T030000
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU
TZOFFSETFROM:+0200
TZOFFSETTO:+0100
TZNAME:CET
END:STANDARD
BEGIN:DAYLIGHT
DTSTART:19700329T020000
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU
TZOFFSETFROM:+0100
TZOFFSETTO:+0200
TZNAME:CEST
END:DAYLIGHT
END:VTIMEZONE'''


def fold(line):
    """RFC 5545 folding: at most 75 octets per line, never inside a UTF-8 sequence."""
    data = line.encode()
    parts, start, limit = [], 0, 75
    while len(data) - start > limit:
        end = start + limit
        while data[end] & 0xC0 == 0x80:
            end -= 1
        parts.append(data[start:end])
        start, limit = end, 74
    parts.append(data[start:])
    return b'\r\n '.join(parts)


def text(content, folding=True):
    lines = content.strip('\n').split('\n')
    return b''.join((fold(line) if folding else line.encode()) + b'\r\n' for line in lines)


def calendar(name, body, timezone=False, method=None, folding=True):
    head = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test_files//calendar edge case//EN']
    if method:
        head.append(f'METHOD:{method}')
    if timezone:
        head.append(OSLO)
    files[name] = text('\n'.join(head + [body.strip('\n'), 'END:VCALENDAR']), folding)


def event(uid, *lines, start='DTSTART:20260105T090000Z', end='DURATION:PT1H', summary=None):
    parts = ['BEGIN:VEVENT', f'UID:{uid}@test-files.example', STAMP]
    parts += [line for line in (start, end) if line]
    parts.append(f'SUMMARY:{summary or uid}')
    return '\n'.join(parts + list(lines) + ['END:VEVENT'])


def png(width, height, pixels):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(pixels, 9)) + chunk(b'IEND', b''))


def noise(size):
    seed = hashlib.sha256(b'test_files vcard photo').digest()
    blocks, block = [], seed
    while len(blocks) * 64 < size:
        block = hashlib.sha512(block).digest()
        blocks.append(block)
    return b''.join(blocks)[:size]


def recurrence():
    calendar('rrule_secondly_unbounded.ics', event('secondly', 'RRULE:FREQ=SECONDLY', start='DTSTART:19700101T000000Z',
                                                   end='DURATION:PT1S'))
    calendar('rrule_combinatorial_by_rules.ics', event(
        'combinatorial', 'RRULE:FREQ=YEARLY;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;BYMONTHDAY=' + ','.join(map(str, range(1, 32)))
        + ';BYHOUR=' + ','.join(map(str, range(24))) + ';BYMINUTE=' + ','.join(map(str, range(60)))
        + ';BYSECOND=' + ','.join(map(str, range(60))), start='DTSTART:20260101T000000Z', end='DURATION:PT1S'))
    calendar('rrule_never_matches_feb30.ics', event('feb30', 'RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30'))
    calendar('rrule_count_int32_max_minutely.ics', event('count-max', 'RRULE:FREQ=MINUTELY;COUNT=2147483647', end='DURATION:PT1M'))
    calendar('rrule_until_before_dtstart.ics', event('until-before', 'RRULE:FREQ=DAILY;UNTIL=20250101T000000Z'))
    calendar('rrule_until_date_with_datetime_dtstart.ics', event('until-type', 'RRULE:FREQ=DAILY;UNTIL=20260110'))
    calendar('rrule_two_rrules.ics', event('two-rrules', 'RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=4', 'RRULE:FREQ=WEEKLY;BYDAY=TH;COUNT=4'))
    calendar('rrule_count_and_until.ics', event('count-until', 'RRULE:FREQ=DAILY;COUNT=5;UNTIL=20260110T000000Z'))
    calendar('rrule_monthly_31st.ics', event('monthly-31', 'RRULE:FREQ=MONTHLY;BYMONTHDAY=31;COUNT=12', start='DTSTART:20260131T090000Z'))
    calendar('rrule_monthly_31st_date_overflow.ics', event('monthly-jan31', 'RRULE:FREQ=MONTHLY;COUNT=6', start='DTSTART:20260131T090000Z'))
    calendar('rrule_yearly_feb29.ics', event('feb29', 'RRULE:FREQ=YEARLY;COUNT=4', start='DTSTART:20240229T090000Z'))
    calendar('rrule_fifth_friday.ics', event('fifth-friday', 'RRULE:FREQ=MONTHLY;BYDAY=5FR;COUNT=6'))
    calendar('rrule_last_workday_bysetpos.ics', event('last-workday', 'RRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=12'))
    calendar('rrule_byweekno_53_wkst_mo.ics', event('weekno-mo', 'RRULE:FREQ=YEARLY;BYWEEKNO=53;BYDAY=MO;WKST=MO;COUNT=3'))
    calendar('rrule_byweekno_1_wkst_su.ics', event('weekno-su', 'RRULE:FREQ=YEARLY;BYWEEKNO=1;BYDAY=SU;WKST=SU;COUNT=3'))
    calendar('rrule_weekly_interval_wkst.ics', event('wkst', 'RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;COUNT=6',
                                                     start='DTSTART:20260106T090000Z'))
    calendar('rrule_byyearday_negative.ics', event('yearday', 'RRULE:FREQ=YEARLY;BYYEARDAY=-1,-366;COUNT=6'))
    calendar('rrule_rscale_hebrew_leap_month.ics', event('rscale', 'RRULE:RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD;COUNT=5',
                                                         start='DTSTART;VALUE=DATE:20140208', end=None))
    calendar('rrule_unknown_part.ics', event('unknown-part', 'RRULE:FREQ=DAILY;COUNT=3;X-FOO=BAR'))
    calendar('rrule_invalid_freq.ics', event('bad-freq', 'RRULE:FREQ=FORTNIGHTLY;COUNT=3'))
    calendar('rrule_lowercase_and_spaces.ics', event('lowercase', 'RRULE:freq=daily; count=3'))
    calendar('rdate_period_and_exdate_overlap.ics', event(
        'rdate-exdate', 'RRULE:FREQ=DAILY;COUNT=5', 'RDATE;VALUE=PERIOD:20260110T090000Z/PT2H,20260111T090000Z/20260111T120000Z',
        'RDATE:20260107T090000Z', 'EXDATE:20260107T090000Z,20260108T090000Z'))
    calendar('exdate_wrong_timezone.ics', event('exdate-tz', 'RRULE:FREQ=DAILY;COUNT=3', 'EXDATE;TZID=Europe/Oslo:20260106T090000',
                                                start='DTSTART;TZID=Europe/Oslo:20260105T090000'), timezone=True)
    calendar('recurrence_id_override_and_orphan.ics', '\n'.join([
        event('override', 'RRULE:FREQ=DAILY;COUNT=5', summary='Daily'),
        event('override', 'RECURRENCE-ID:20260107T090000Z', start='DTSTART:20260107T150000Z', summary='Moved to the afternoon'),
        event('override', 'RECURRENCE-ID;RANGE=THISANDFUTURE:20260108T090000Z', start='DTSTART:20260108T100000Z',
              summary='This and future one hour later'),
        event('override', 'RECURRENCE-ID:20260301T090000Z', start='DTSTART:20260301T090000Z', summary='Orphan: no such instance'),
        event('override', 'RECURRENCE-ID:20260106T090000Z', 'STATUS:CANCELLED', start='DTSTART:20260106T090000Z', summary='Cancelled instance'),
    ]))
    calendar('recurrence_id_only_no_master.ics', event('no-master', 'RECURRENCE-ID:20260107T090000Z', start='DTSTART:20260107T090000Z'))


def timezones():
    calendar('dst_gap_oslo_0230.ics', event('dst-gap', start='DTSTART;TZID=Europe/Oslo:20260329T023000',
                                             end='DTEND;TZID=Europe/Oslo:20260329T033000', summary='02:30 does not exist on 2026-03-29'), timezone=True)
    calendar('dst_overlap_oslo_0230.ics', event('dst-overlap', start='DTSTART;TZID=Europe/Oslo:20261025T023000',
                                                 end='DURATION:PT1H', summary='02:30 happens twice on 2026-10-25'), timezone=True)
    calendar('dst_daily_0230_across_both.ics', event('dst-daily', 'RRULE:FREQ=DAILY;UNTIL=20261027T000000Z',
                                                     start='DTSTART;TZID=Europe/Oslo:20260327T023000', end='DURATION:PT30M'), timezone=True)
    calendar('dst_duration_vs_dtend.ics', '\n'.join([
        event('dst-duration', start='DTSTART;TZID=Europe/Oslo:20260329T010000', end='DURATION:PT24H', summary='PT24H: 25 wall-clock hours later'),
        event('dst-day', start='DTSTART;TZID=Europe/Oslo:20260329T010000', end='DURATION:P1D', summary='P1D: same wall-clock time next day'),
    ]), timezone=True)
    calendar('dst_gap_new_york_no_vtimezone.ics', event('ny-gap', start='DTSTART;TZID=America/New_York:20260308T023000'))
    calendar('skipped_day_pacific_apia_2011.ics', event('apia', 'RRULE:FREQ=DAILY;COUNT=5', start='DTSTART;TZID=Pacific/Apia:20111228T120000',
                                                        summary='2011-12-30 does not exist in Samoa'))
    calendar('half_hour_dst_lord_howe.ics', event('lord-howe', start='DTSTART;TZID=Australia/Lord_Howe:20261004T021500'))
    calendar('offset_0545_kathmandu.ics', event('kathmandu', start='DTSTART;TZID=Asia/Kathmandu:20260105T090000'))
    calendar('tzid_unknown_no_vtimezone.ics', event('mars', start='DTSTART;TZID=Mars/Olympus_Mons:20260105T090000'))
    calendar('tzid_windows_name.ics', event('windows', start='DTSTART;TZID="W. Europe Standard Time":20260105T090000'))
    calendar('tzid_with_slash_prefix.ics', event('slash', start='DTSTART;TZID=/mozilla.org/20050126_1/Europe/Oslo:20260105T090000'))
    calendar('vtimezone_conflicts_with_iana.ics', '\n'.join([
        'BEGIN:VTIMEZONE', 'TZID:Europe/Oslo', 'BEGIN:STANDARD', 'DTSTART:19700101T000000', 'TZOFFSETFROM:+0500', 'TZOFFSETTO:+0500',
        'TZNAME:FAKE', 'END:STANDARD', 'END:VTIMEZONE',
        event('conflict', start='DTSTART;TZID=Europe/Oslo:20260105T090000', summary='VTIMEZONE says +05:00, IANA says +01:00')]))
    calendar('vtimezone_offset_with_seconds.ics', '\n'.join([
        'BEGIN:VTIMEZONE', 'TZID:Europe/Amsterdam-1937', 'BEGIN:STANDARD', 'DTSTART:19370701T000000', 'TZOFFSETFROM:+001932',
        'TZOFFSETTO:+0020', 'TZNAME:+0020', 'END:STANDARD', 'END:VTIMEZONE',
        event('seconds', start='DTSTART;TZID=Europe/Amsterdam-1937:19380105T090000')]))
    calendar('x_wr_timezone_floating.ics', 'X-WR-TIMEZONE:Europe/Oslo\n' + event('x-wr', start='DTSTART:20260105T090000',
                                                                                    summary='Floating time, X-WR-TIMEZONE says Oslo'))
    calendar('floating_start_utc_end.ics', event('mixed', start='DTSTART:20260105T090000', end='DTEND:20260105T100000Z'))
    calendar('utc_with_tzid.ics', event('utc-tzid', start='DTSTART;TZID=Europe/Oslo:20260105T090000Z'), timezone=True)


def dates():
    calendar('dtend_before_dtstart.ics', event('negative', start='DTSTART:20260105T100000Z', end='DTEND:20260105T090000Z'))
    calendar('negative_duration.ics', event('negative-duration', end='DURATION:-PT1H'))
    calendar('dtend_and_duration.ics', event('both', 'DURATION:PT2H', end='DTEND:20260105T100000Z'))
    calendar('allday_zero_length.ics', event('zero-allday', start='DTSTART;VALUE=DATE:20260105', end='DTEND;VALUE=DATE:20260105'))
    calendar('allday_no_dtend.ics', event('allday-only-start', start='DTSTART;VALUE=DATE:20260105', end=None))
    calendar('date_and_datetime_mixed.ics', event('mixed-types', start='DTSTART;VALUE=DATE:20260105', end='DTEND:20260106T120000Z'))
    calendar('year_bounds.ics', '\n'.join([
        event('year-1', start='DTSTART:00010101T000000Z', summary='Year 1'),
        event('year-9999', start='DTSTART:99991231T230000Z', summary='Year 9999, ends in year 10000'),
        event('epoch-negative', start='DTSTART:19000101T000000Z', summary='Before the Unix epoch'),
        event('y2038', start='DTSTART:20380119T031407Z', end='DURATION:PT2S', summary='Crosses 2038-01-19T03:14:07Z'),
    ]))
    calendar('leap_second.ics', event('leap-second', start='DTSTART:20161231T235960Z', end='DURATION:PT1S'))
    calendar('invalid_dates.ics', '\n'.join([
        event('feb-30', start='DTSTART:20260230T090000Z'),
        event('hour-25', start='DTSTART:20260105T250000Z'),
        event('iso-extended', start='DTSTART:2026-01-05T09:00:00Z'),
    ]))
    calendar('no_dtstart.ics', event('no-start', start=None, end=None))


def structure():
    files['missing_end_vcalendar.ics'] = text('BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//test_files//EN\n' + event('truncated'))
    calendar('end_mismatch.ics', event('mismatch').replace('END:VEVENT', 'END:VTODO'))
    calendar('vevent_inside_vevent.ics', event('outer').replace('END:VEVENT', event('inner') + '\nEND:VEVENT'))
    nested = 'BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT1M\nDESCRIPTION:nested\n'
    calendar('nested_valarm_10000_deep.ics', event('deep', nested * 10000 + 'END:VALARM\n' * 10000).replace('\n\n', '\n'))
    files['no_version_no_prodid.ics'] = text('BEGIN:VCALENDAR\n' + event('bare') + '\nEND:VCALENDAR')
    files['empty_vcalendar.ics'] = text('BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//test_files//EN\nEND:VCALENDAR')
    files['two_vcalendars_one_file.ics'] = b''.join(text('\n'.join(['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//test_files//EN',
                                                                     event(f'cal-{n}'), 'END:VCALENDAR'])) for n in (1, 2))
    calendar('duplicate_uid_different_events.ics', event('same', summary='First') + '\n' + event('same', summary='Second'))
    calendar('uid_missing.ics', event('x').replace('UID:x@test-files.example\n', ''))
    calendar('version_1_0_in_2_0_syntax.ics', event('version'))
    files['version_1_0_in_2_0_syntax.ics'] = files['version_1_0_in_2_0_syntax.ics'].replace(b'VERSION:2.0', b'VERSION:1.0')
    calendar('unknown_components_and_properties.ics', '\n'.join([
        'BEGIN:X-TEST-FILES-COMPONENT', 'X-WHATEVER:1', 'END:X-TEST-FILES-COMPONENT', 'BEGIN:VFUTURE', 'FUTURE-PROP:2', 'END:VFUTURE',
        event('unknown', 'X-TEST-FILES-FLAG;X-PARAM=1:yes', 'NEWIANAPROP:value')]))
    calendar('many_events_5000.ics', '\n'.join(event(f'many-{n}', start=f'DTSTART:2026{1 + n % 12:02d}{1 + n % 28:02d}T{n % 24:02d}0000Z')
                                                  for n in range(5000)))
    calendar('attendees_2000.ics', event('crowd', 'ORGANIZER;CN=Test Files:mailto:organizer@test-files.example',
                                         *(f'ATTENDEE;CN=Person {n};RSVP=TRUE:mailto:person{n}@test-files.example' for n in range(2000))),
             method='REQUEST')
    calendar('description_1MiB.ics', event('long', 'DESCRIPTION:' + ('Lorem ipsum dolor sit amet. ' * 37450)[:1048576]))
    calendar('attach_binary_512KiB.ics', event('binary', 'ATTACH;FMTTYPE=application/octet-stream;ENCODING=BASE64;VALUE=BINARY:'
                                               + base64.b64encode(noise(524288)).decode()))


def syntax():
    body = event('folding', 'DESCRIPTION:' + 'Blåbærsyltetøy 🦀 ' * 20)
    good = text(OSLO + '\n' + body)
    raw = body.encode()
    split = raw.index('🦀'.encode()) + 2
    head = b'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test_files//EN\r\n'
    files['folding_inside_utf8_sequence.ics'] = head + raw[:split].replace(b'\n', b'\r\n') + b'\r\n ' + raw[split:].replace(b'\n', b'\r\n') + b'\r\nEND:VCALENDAR\r\n'
    files['folding_with_tab.ics'] = head + text(event('tab', 'DESCRIPTION:' + 'x' * 80)).replace(b'x' * 80, b'x' * 70 + b'\r\n\t' + b'x' * 10) + b'END:VCALENDAR\r\n'
    files['line_endings_lf_only.ics'] = (head + good + b'END:VCALENDAR\r\n').replace(b'\r\n', b'\n')
    files['line_endings_cr_only.ics'] = (head + good + b'END:VCALENDAR\r\n').replace(b'\r\n', b'\r')
    files['utf8_bom.ics'] = b'\xef\xbb\xbf' + head + text(event('bom')) + b'END:VCALENDAR\r\n'
    files['utf16le_bom.ics'] = (head + text(event('utf16', summary='UTF-16 LE')) + b'END:VCALENDAR\r\n').decode().encode('utf-16')
    files['latin1_not_utf8.ics'] = head + text(event('latin1')).replace(b'SUMMARY:latin1', 'SUMMARY:Blåbær in ISO-8859-1'.encode('latin-1')) + b'END:VCALENDAR\r\n'
    files['unfolded_line_100KiB.ics'] = head + text(event('long-line', 'DESCRIPTION:' + 'y' * 102400), folding=False) + b'END:VCALENDAR\r\n'
    calendar('escaping_and_params.ics', event(
        'escaping', 'DESCRIPTION:comma\\, semicolon\\; backslash\\\\ newline\\nN\\Nend',
        'LOCATION;ALTREP="https://test-files.example/map?a=1;b=2":Room 1\\, floor 2',
        'X-PARAM-QUOTES;X-A="value with ^"caret^" quotes ^n and ^^ caret":RFC 6868',
        'CATEGORIES:a,b\\,c,d', 'RESOURCES:projector,"quoted"', 'COMMENT;LANGUAGE=nb:Kommentar',
        summary='Colon: in summary; semicolon'))
    calendar('null_and_control_chars.ics', event('control', 'DESCRIPTION:before\x00after\x07bell\x1b[31mred\x1b[0m'))
    calendar('rfc7986_properties.ics', 'NAME:test_files\nCOLOR:turquoise\nREFRESH-INTERVAL;VALUE=DURATION:PT1H\nSOURCE;VALUE=URI:'
             + CANARY + '/calendar.ics\n' + event('rfc7986', 'COLOR:red', f'IMAGE;VALUE=URI;DISPLAY=BADGE;FMTTYPE=image/png:{CANARY}/image.png',
                                                  f'CONFERENCE;VALUE=URI;FEATURE=AUDIO,VIDEO;LABEL=Join:{CANARY}/meeting'))


def components():
    calendar('vtodo_edge.ics', '\n'.join([
        'BEGIN:VTODO', 'UID:todo-percent@test-files.example', STAMP, 'SUMMARY:Percent over 100', 'PERCENT-COMPLETE:150',
        'STATUS:COMPLETED', 'COMPLETED:20250101T000000Z', 'DTSTART:20260101T000000Z', 'DUE:20251231T000000Z', 'END:VTODO',
        'BEGIN:VTODO', 'UID:todo-recurring@test-files.example', STAMP, 'SUMMARY:Recurring todo', 'DTSTART:20260105T090000Z',
        'DUE:20260105T170000Z', 'RRULE:FREQ=WEEKLY;COUNT=3', 'RELATED-TO;RELTYPE=PARENT:todo-percent@test-files.example', 'END:VTODO']))
    calendar('vjournal.ics', 'BEGIN:VJOURNAL\nUID:journal@test-files.example\n' + STAMP + '\nDTSTART;VALUE=DATE:20260105\n'
             'SUMMARY:Journal entry\nDESCRIPTION:First paragraph\nDESCRIPTION:Second DESCRIPTION is allowed in VJOURNAL\nEND:VJOURNAL')
    calendar('vfreebusy.ics', 'BEGIN:VFREEBUSY\nUID:freebusy@test-files.example\n' + STAMP + '\nDTSTART:20260105T000000Z\n'
             'DTEND:20260106T000000Z\nORGANIZER:mailto:organizer@test-files.example\n'
             'FREEBUSY;FBTYPE=BUSY:20260105T090000Z/PT1H,20260105T130000Z/20260105T150000Z\n'
             'FREEBUSY;FBTYPE=BUSY-TENTATIVE:20260105T160000Z/PT30M\nEND:VFREEBUSY', method='REPLY')
    calendar('vavailability.ics', 'BEGIN:VAVAILABILITY\nUID:availability@test-files.example\n' + STAMP + '\nDTSTART:20260105T000000Z\n'
             'BUSYTYPE:BUSY-UNAVAILABLE\nBEGIN:AVAILABLE\nUID:available@test-files.example\n' + STAMP + '\n'
             'DTSTART;TZID=Europe/Oslo:20260105T080000\nDTEND;TZID=Europe/Oslo:20260105T160000\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\n'
             'SUMMARY:Office hours\nEND:AVAILABLE\nEND:VAVAILABILITY', timezone=True)
    organizer = 'ORGANIZER;CN=Test Files:mailto:organizer@test-files.example'
    attendee = 'ATTENDEE;CN=Jane Doe;PARTSTAT={}:mailto:jane.doe@test-files.example'
    calendar('itip_cancel.ics', event('itip', organizer, attendee.format('NEEDS-ACTION'), 'SEQUENCE:1', 'STATUS:CANCELLED'), method='CANCEL')
    calendar('itip_reply_accepted.ics', event('itip', organizer, attendee.format('ACCEPTED'), 'SEQUENCE:0'), method='REPLY')
    calendar('itip_counter.ics', event('itip', organizer, attendee.format('NEEDS-ACTION'), 'SEQUENCE:0',
                                       start='DTSTART:20260105T140000Z'), method='COUNTER')
    calendar('itip_reply_from_non_attendee.ics', event('itip', organizer, 'ATTENDEE;PARTSTAT=ACCEPTED:mailto:stranger@test-files.example'),
             method='REPLY')
    calendar('itip_request_sequence_regression.ics', event('itip', organizer, attendee.format('NEEDS-ACTION'), 'SEQUENCE:-1'), method='REQUEST')


def hostile():
    calendar('hostile_attach_and_url.ics', event(
        'hostile-uri', 'ATTACH:file:///etc/passwd', 'ATTACH:smb://test-files.example/share/canary.txt', f'ATTACH;FMTTYPE=text/html:{CANARY}/attach.html',
        'URL:javascript:alert(document.domain)', 'LOCATION;ALTREP="file:///C:/Windows/win.ini":Room',
        'ATTENDEE;CN="<img src=x onerror=alert(1)>":mailto:attendee@test-files.example'))
    calendar('hostile_html_description.ics', event(
        'hostile-html', 'DESCRIPTION:plain text part',
        f'X-ALT-DESC;FMTTYPE=text/html:<html><body><script>alert(\'test_files\')</script><img src="{CANARY}/pixel.gif"></body></html>',
        summary='<script>alert(\'test_files\')</script>'))
    calendar('hostile_csv_formula.ics', event('formula', 'LOCATION:@SUM(1+1)*cmd|\' /C echo test_files\'!A0', 'DESCRIPTION:+1+1',
                                              summary=f'=HYPERLINK("{CANARY}/csv","click")'))
    calendar('hostile_alarms.ics', event(
        'alarms', 'BEGIN:VALARM', 'ACTION:PROCEDURE', 'TRIGGER:-PT5M', 'ATTACH;FMTTYPE=application/x-sh:file:///bin/echo', 'END:VALARM',
        'BEGIN:VALARM', 'ACTION:AUDIO', 'TRIGGER:-PT5M', f'ATTACH;FMTTYPE=audio/basic:{CANARY}/sound.au', 'END:VALARM',
        'BEGIN:VALARM', 'ACTION:EMAIL', 'TRIGGER:-PT5M', 'ATTENDEE:mailto:someone-else@test-files.example', 'SUMMARY:alarm mail',
        'DESCRIPTION:Alarm that sends mail to a third party', 'END:VALARM',
        'BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER;VALUE=DATE-TIME:20260105T085959Z', 'REPEAT:1000000', 'DURATION:PT1S', 'DESCRIPTION:repeat bomb',
        'END:VALARM'))
    calendar('hostile_ics_injection_in_value.ics', event('injection', 'DESCRIPTION:line\\nEND:VEVENT\\nBEGIN:VEVENT\\nUID:injected',
                                                         summary='Escaped CRLF injection attempt'))
    raw = text(event('raw-injection', summary='before'))
    files['hostile_raw_crlf_in_summary.ics'] = (b'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test_files//EN\r\n'
                                                 + raw.replace(b'SUMMARY:before', b'SUMMARY:before\rEND:VEVENT\rBEGIN:VEVENT\rUID:injected')
                                                 + b'END:VCALENDAR\r\n')


def formats():
    files['jcal_rfc7265.json'] = (json.dumps(['vcalendar', [['version', {}, 'text', '2.0'], ['prodid', {}, 'text', '-//test_files//EN']], [
        ['vevent', [['uid', {}, 'text', 'jcal@test-files.example'], ['dtstamp', {}, 'date-time', '2026-01-01T00:00:00Z'],
                    ['dtstart', {'tzid': 'Europe/Oslo'}, 'date-time', '2026-01-05T09:00:00'], ['duration', {}, 'duration', 'PT1H'],
                    ['rrule', {}, 'recur', {'freq': 'WEEKLY', 'byday': ['MO', 'WE'], 'count': 4}], ['summary', {}, 'text', 'jCal event'],
                    ['x-test-files', {}, 'unknown', 'raw']], []]]], indent=1) + '\n').encode()
    files['xcal_rfc6321.xml'] = '''<?xml version="1.0" encoding="utf-8"?>
<icalendar xmlns="urn:ietf:params:xml:ns:icalendar-2.0">
 <vcalendar>
  <properties><version><text>2.0</text></version><prodid><text>-//test_files//EN</text></prodid></properties>
  <components>
   <vevent>
    <properties>
     <uid><text>xcal@test-files.example</text></uid>
     <dtstamp><date-time>2026-01-01T00:00:00Z</date-time></dtstamp>
     <dtstart><parameters><tzid><text>Europe/Oslo</text></tzid></parameters><date-time>2026-01-05T09:00:00</date-time></dtstart>
     <duration><duration>PT1H</duration></duration>
     <rrule><recur><freq>WEEKLY</freq><count>4</count><byday>MO</byday><byday>WE</byday></recur></rrule>
     <summary><text>xCal event</text></summary>
    </properties>
   </vevent>
  </components>
 </vcalendar>
</icalendar>
'''.encode()
    files['vcalendar_1_0.vcs'] = text('BEGIN:VCALENDAR\nVERSION:1.0\nPRODID:-//test_files//EN\nTZ:+01\nDAYLIGHT:TRUE;+02;20260329T010000Z;'
                                      '20261025T010000Z;CET;CEST\nBEGIN:VEVENT\nUID:vcs@test-files.example\nDTSTART:20260105T080000Z\n'
                                      'DTEND:20260105T090000Z\nRRULE:W1 MO WE #4\nSUMMARY;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:Bl=C3=A5b=C3=A6r\n'
                                      'AALARM:20260105T074500Z;;0;\nEND:VEVENT\nEND:VCALENDAR')


def vcard(name, *cards, folding=True):
    files[name] = b''.join(text(card, folding) for card in cards)


def card(version, *lines):
    return '\n'.join(['BEGIN:VCARD', f'VERSION:{version}', *lines, 'END:VCARD'])


def contacts():
    photo = png(1024, 768, b''.join(b'\0' + row for row in (noise(1024 * 768 * 3)[n * 3072:(n + 1) * 3072] for n in range(768))))
    vcard('vcard_huge_photo_3MiB.vcf', card('3.0', 'N:Photo;Huge;;;', 'FN:Huge Photo', 'PHOTO;ENCODING=b;TYPE=PNG:' + base64.b64encode(photo).decode()))
    vcard('vcard_photo_decompression_bomb.vcf', card('4.0', 'FN:Photo Bomb', 'PHOTO:data:image/png;base64,'
                                                     + base64.b64encode(BOMB_PNG.read_bytes()).decode()))
    vcard('vcard_photo_mediatype_mismatch.vcf', card('4.0', 'FN:Mismatch', 'PHOTO:data:image/jpeg;base64,' + base64.b64encode(png(1, 1, b'\0\0\0\0')).decode()))
    svg = f'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(\'test_files\')</script><image href="{CANARY}/svg.png"/></svg>'
    vcard('vcard_photo_svg_script.vcf', card('4.0', 'FN:SVG Photo', 'PHOTO:data:image/svg+xml;base64,' + base64.b64encode(svg.encode()).decode()))
    vcard('vcard_remote_uris.vcf', card('4.0', 'FN:Remote', f'PHOTO:{CANARY}/photo.png', f'LOGO:{CANARY}/logo.png', f'SOUND:{CANARY}/sound.ogg',
                                        f'KEY:{CANARY}/key.asc', 'PHOTO:file:///etc/passwd', 'URL:javascript:alert(1)', f'SOURCE:{CANARY}/card.vcf',
                                        f'FBURL:{CANARY}/freebusy.ifb', f'CALURI:{CANARY}/calendar.ics'))
    vcard('vcard_hostile_text.vcf', card('3.0', 'N:<script>alert(1)</script>;Jane;;;', "FN:<img src=x onerror=alert('test_files')>",
                                         f'ORG:=HYPERLINK("{CANARY}/csv","x")', 'NOTE:+cmd|\' /C echo test_files\'!A0',
                                         'TITLE:\u202eexe.txt', 'EMAIL:"<script>"@test-files.example'))
    vcard('vcard_2_1_quoted_printable.vcf', card('2.1', 'N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=C3=86s=C3=B8y;J=C3=B8ran;;;',
                                                 'FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:J=C3=B8ran =C3=86s=C3=B8y',
                                                 'NOTE;ENCODING=QUOTED-PRINTABLE:first line=0D=0A=', 'second line with soft break',
                                                 'TEL;WORK;VOICE:+47-555-00000', 'ADR;HOME;CHARSET=ISO-8859-1:;;Testveien 1;Oslo;;0150;Norway'), folding=False)
    vcard('vcard_2_1_latin1.vcf', card('2.1', 'FN;CHARSET=ISO-8859-1:Jøran'), folding=False)
    files['vcard_2_1_latin1.vcf'] = files['vcard_2_1_latin1.vcf'].replace('Jøran'.encode(), 'Jøran'.encode('latin-1'))
    vcard('vcard_3_agent_nested.vcf', card('3.0', 'FN:Boss', 'AGENT:BEGIN:VCARD\\nVERSION:3.0\\nFN:Assistant\\nTEL:+47-555-00001\\nEND:VCARD\\n'))
    vcard('vcard_4_group_and_kind.vcf',
          card('4.0', 'KIND:group', 'FN:Test Files team', 'MEMBER:urn:uuid:03a0e51f-d1aa-4385-8a53-e29025acd8af',
               'MEMBER:mailto:jane.doe@test-files.example', 'MEMBER:urn:uuid:ffffffff-0000-0000-0000-000000000000'),
          card('4.0', 'UID:urn:uuid:03a0e51f-d1aa-4385-8a53-e29025acd8af', 'FN:John Doe', 'KIND:individual',
               'RELATED;TYPE=co-worker:urn:uuid:03a0e51f-d1aa-4385-8a53-e29025acd8af'),
          card('4.0', 'KIND:org', 'FN:Test Files', 'ORG:Test Files'), card('4.0', 'KIND:location', 'FN:Meeting room'),
          card('4.0', 'KIND:x-robot', 'FN:Unknown kind'))
    vcard('vcard_apple_item_groups.vcf', card('3.0', 'N:Doe;Jane;;;', 'FN:Jane Doe', 'item1.TEL:+47-555-00000', 'item1.X-ABLabel:_$!<Mobile>!$_',
                                              'item2.EMAIL;type=INTERNET:jane.doe@test-files.example', 'item2.X-ABLabel:Custom label',
                                              'item3.ADR;type=HOME;type=pref:;;Testveien 1;Oslo;;0150;Norway', 'item3.X-ABADR:no',
                                              'X-ABShowAs:COMPANY', 'X-SOCIALPROFILE;type=twitter:https://test-files.example/jane'))
    vcard('vcard_bday_variants.vcf', *(card('4.0', f'FN:Bday {n}', line) for n, line in enumerate([
        'BDAY:--0412', 'BDAY:1604', 'BDAY:19961415', 'BDAY;VALUE=text:circa 1800', 'BDAY:00000101', 'BDAY:20260229',
        'BDAY:1990-01-01T12:00:00+0100', 'ANNIVERSARY:---12', 'BDAY;CALSCALE=hebrew:57860412'])))
    vcard('vcard_structure_errors.vcf', card('4.0', 'N:Doe;NoFN;;;'), card('3.0', 'FN:No version').replace('VERSION:3.0\n', ''),
          card('5.0', 'FN:Version 5'), 'BEGIN:VCARD\nVERSION:3.0\nFN:Missing END', card('3.0', 'FN:After missing END'))
    vcard('vcard_n_field_counts.vcf', card('3.0', 'N:OnlyFamily', 'FN:Only family'), card('3.0', 'N:A;B;C;D;E;F;G;H', 'FN:Eight components'),
          card('4.0', 'N:Doe,Smith;Jane,J.;Ann\\,Marie;Dr.;Jr.', 'FN:Lists in N'))
    vcard('vcard_unicode_names.vcf', card('4.0', 'FN:محمد عبد الله', 'N:عبد الله;محمد;;;'), card('4.0', 'FN:Zoë Zoë'),
          card('4.0', 'FN:👩\u200d👩\u200d👧\u200d👦 Family'), card('4.0', 'FN:Ｆｕｌｌｗｉｄｔｈ'), card('4.0', 'FN:Z\u0336a\u0336l\u0336g\u0336o\u0336'),
          card('4.0', 'FN:\u200b\u200b'), card('4.0', 'FN;LANGUAGE=ja:山田太郎', 'FN;LANGUAGE=ja-Latn:Yamada Taro', 'N;SORT-AS="やまだ,たろう":山田;太郎;;;'))
    vcard('vcard_unfolded_line_1MiB.vcf', card('4.0', 'FN:Long note', 'NOTE:' + 'z' * 1048576), folding=False)
    vcard('vcard_emails_10000.vcf', card('4.0', 'FN:Many emails', *(f'EMAIL;TYPE=work;PREF={1 + n % 100}:user{n}@test-files.example' for n in range(10000))))
    vcard('vcard_contacts_2000.vcf', *(card('3.0', f'N:Person{n};Test;;;', f'FN:Test Person{n}', f'EMAIL:person{n}@test-files.example',
                                            f'TEL:+47-555-{n:05d}') for n in range(2000)))
    vcard('vcard_tel_and_adr_edge.vcf', card('4.0', 'FN:Odd values', 'TEL;VALUE=uri:tel:+47-555-00000;ext=123', 'TEL;VALUE=text:call me maybe',
                                             'TEL:sip:jane@test-files.example', 'TEL:tel:*21*%2B4755500000%23', 'ADR:;;;;;;',
                                             'ADR;GEO="geo:999,999";TZ=Mars/Olympus_Mons:;;Street\\;with\\,separators;Oslo;;;',
                                             'GEO:geo:91.0,181.0', 'TZ:+99:99', 'EMAIL:not-an-email', 'URL:http://[::1]:99999/'))
    vcard('vcard_line_endings_lf.vcf', card('3.0', 'FN:LF only', 'NOTE:Unix line endings'))
    files['vcard_line_endings_lf.vcf'] = files['vcard_line_endings_lf.vcf'].replace(b'\r\n', b'\n')
    vcard('vcard_ldap_reference.vcf', card('3.0', 'FN:LDAP', 'SOURCE:ldap://ldap.test-files.example/cn=Jane%20Doe,o=Test%20Files',
                                           'KEY;ENCODING=b;TYPE=X509:' + base64.b64encode(b'not really a certificate').decode()))
    files['jcard_rfc7095.json'] = (json.dumps(['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Jane Doe'],
                                                         ['n', {}, 'text', ['Doe', 'Jane', '', '', '']],
                                                         ['tel', {'type': ['work', 'voice']}, 'uri', 'tel:+47-555-00000'],
                                                         ['email', {}, 'text', 'jane.doe@test-files.example'],
                                                         ['x-unknown', {}, 'unknown', 'raw'], ['bday', {}, 'date-and-or-time', '--04-12']]],
                                              indent=1, ensure_ascii=False) + '\n').encode()
    files['xcard_rfc6351.xml'] = '''<?xml version="1.0" encoding="UTF-8"?>
<vcards xmlns="urn:ietf:params:xml:ns:vcard-4.0">
 <vcard>
  <fn><text>Jane Doe</text></fn>
  <n><surname>Doe</surname><given>Jane</given><additional/><prefix/><suffix/></n>
  <tel><parameters><type><text>work</text><text>voice</text></type></parameters><uri>tel:+47-555-00000</uri></tel>
  <email><text>jane.doe@test-files.example</text></email>
  <bday><date>--0412</date></bday>
 </vcard>
</vcards>
'''.encode()
    files['contacts_thunderbird.ldif'] = text('''dn: cn=Jane Doe,mail=jane.doe@test-files.example
objectclass: top
objectclass: person
objectclass: inetOrgPerson
objectclass: mozillaAbPersonAlpha
cn: Jane Doe
givenName: Jane
sn: Doe
mail: jane.doe@test-files.example
telephoneNumber: +47-555-00000

dn:: Y249SsO4cmFuIMOGc8O4eSxtYWlsPWpvcmFuQHRlc3QtZmlsZXMuZXhhbXBsZQ==
objectclass: top
objectclass: person
cn:: SsO4cmFuIMOGc8O4eQ==
mail: joran@test-files.example
description: folded
 continuation line
''', folding=False)
    files['contacts_google.csv'] = ('Name,Given Name,Family Name,E-mail 1 - Type,E-mail 1 - Value,Phone 1 - Type,Phone 1 - Value,Notes\r\n'
                                    'Jane Doe,Jane,Doe,* Work,jane.doe@test-files.example,Mobile,+47-555-00000,"multi\nline, with comma"\r\n'
                                    f'"=HYPERLINK(""{CANARY}/csv"",""x"")",Formula,Injection,,formula@test-files.example,,,"@SUM(1+1)"\r\n'
                                    'Jøran Æsøy,Jøran,Æsøy,* Home,joran@test-files.example ::: joran2@test-files.example,,,\r\n').encode()
    files['contacts_outlook.csv'] = ('"First Name","Middle Name","Last Name","E-mail Address","Business Phone","Birthday"\r\n'
                                     '"Jane","","Doe","jane.doe@test-files.example","+47-555-00000","1/1/1990"\r\n'
                                     '"Jøran","","Æsøy","joran@test-files.example","","0/0/00"\r\n').encode('cp1252')


CHECK = r'''
import itertools, json, sys
from datetime import datetime, timezone
tool, path = sys.argv[1:3]
cap = int(sys.argv[3])
data = open(path, 'rb').read()
if tool == 'icalendar':
    import icalendar
    calendars = icalendar.Calendar.from_ical(data, multiple=True)
    components = sorted({c.name for cal in calendars for c in cal.walk()})
    print(json.dumps({'calendars': len(calendars), 'components': components,
                      'events': sum(len(cal.walk('VEVENT')) for cal in calendars), 'errors': sorted({str(e) for cal in calendars for c in cal.walk() for e in c.errors})[:5]}))
elif tool == 'recurring_ical_events':
    import icalendar, recurring_ical_events
    calendar = icalendar.Calendar.from_ical(data)
    start, end = datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2027, 1, 1, tzinfo=timezone.utc)
    found = list(itertools.islice(recurring_ical_events.of(calendar, components=['VEVENT', 'VTODO', 'VJOURNAL']).between(start, end), cap + 1))
    found.sort(key=lambda c: str(c.get('DTSTART').dt if c.get('DTSTART') else ''))
    print(json.dumps({'occurrences in 2026': len(found) if len(found) <= cap else f'more than {cap}',
                      'first': [str(c.get('DTSTART').dt) for c in found[:8] if c.get('DTSTART')]}))
elif tool == 'vobject':
    import vobject
    text = data.decode('utf-8')
    items = list(vobject.readComponents(text))
    print(json.dumps({'components': len(items), 'names': sorted({item.name for item in items}),
                      'fn': [item.fn.value for item in items if hasattr(item, 'fn')][:5]}, ensure_ascii=False))
'''


def check(tool, path):
    try:
        result = subprocess.run([sys.executable, '-c', CHECK, tool, str(path), str(OCCURRENCE_CAP)], capture_output=True, text=True,
                                timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {'timeout': f'{TIMEOUT} s'}
    if result.returncode:
        return {'error': (result.stderr.strip().splitlines() or ['no output'])[-1][:300]}
    return json.loads(result.stdout)


def tools_for(name):
    if name.endswith(('.ics', '.vcs')):
        return ['icalendar', 'recurring_ical_events', 'vobject']
    if name.endswith('.vcf'):
        return ['vobject']
    return []


if __name__ == '__main__':
    for build in (recurrence, timezones, dates, structure, syntax, components, hostile, formats, contacts):
        build()
    out.mkdir(exist_ok=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
    results = {}
    for name in sorted(files):
        results[name] = {tool: check(tool, out / name) for tool in tools_for(name)}
        print(name, json.dumps(results[name], ensure_ascii=False)[:200], flush=True)
    versions = {package: subprocess.run([sys.executable, '-c', f'import importlib.metadata as m; print(m.version({package!r}))'],
                                        capture_output=True, text=True).stdout.strip() for package in ('icalendar', 'recurring-ical-events', 'vobject')}
    (out / 'expected.json').write_text(json.dumps({'versions': versions, 'window': '2026, UTC', 'occurrence cap': OCCURRENCE_CAP,
                                                   'results': results}, indent=1, ensure_ascii=False) + '\n')
