#!/usr/bin/env python3
# Run: _script/container.sh video [python3 _script/container_build.py <step> ...]
# editlist  edge_case/: MP4 edit lists (empty edit = 1 s delay; media_time skipping 0.5 s = negative start)
# gop       edge_case/: open GOP with B-frames (x264) in MKV and TS
# grain     edge_case/: AV1 with film grain synthesis (SVT-AV1)
# mkv       metadata/: MKV with attached font used by ASS subtitles, ordered chapters; edge_case/: stereoscopic side-by-side
#           (MKV StereoMode, H.264 frame-packing SEI)
# location  metadata/: GPS as MP4 udta (c)xyz and MOV com.apple.quicktime.location.ISO6709
# tswrap    edge_case/: MPEG-TS whose PTS crosses the 33-bit wrap
# cenc      streaming/dash_cenc_clearkey/: CENC (AES-CTR) DASH with a published test key (ClearKey)
# dvd       type/dvd_video_ts/: DVD-Video VIDEO_TS (PAL) from dvdauthor
# avif      type/: AVIF image sequence of the same 2 s test pattern as the AV1 MP4
# llhls     streaming/ll_hls/: LL-HLS playlists with EXT-X-PART byte ranges over one fMP4 file
# Each step runs on its own; failures are listed at the end and the exit code is 1.
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

video = Path(__file__).resolve().parent.parent
repo = video.parent
tmp = Path(tempfile.mkdtemp())
TESTSRC = 'testsrc2=size=320x240:rate=25:duration={d}'
TONE = 'sine=frequency=440:duration={d}:sample_rate=48000'
BITEXACT = ['-fflags', '+bitexact', '-flags:v', '+bitexact', '-flags:a', '+bitexact', '-map_metadata', '-1']
SMALL = ['-crf', '35']
KID, KEY, IV = '7465737466696c657300000000000001', '7465737466696c65736b657900000001', '7465737466696c65'  # "testfiles..." test-only


def b64url(hex_value):
    return base64.urlsafe_b64encode(bytes.fromhex(hex_value)).rstrip(b'=').decode()


def run(*cmd, **kwargs):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, errors='replace', **kwargs)


def ffmpeg(*args):
    return run('ffmpeg', '-hide_banner', '-nostdin', '-loglevel', 'error', '-y', *args)


def ffprobe_json(path, *args):
    return json.loads(run('ffprobe', '-v', 'error', '-of', 'json', *args, path).stdout)


def merge_expected(path, update):
    expected = json.loads(path.read_text()) if path.exists() else {}
    for key, value in update.items():
        expected.setdefault(key, {}).update(value)
    path.write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


def source(seconds=2, audio=True, name='src.mp4', video_args=('-c:v', 'libx264', '-g', '50', *SMALL)):
    path = tmp / name
    inputs = ['-f', 'lavfi', '-i', TESTSRC.format(d=seconds)] + (['-f', 'lavfi', '-i', TONE.format(d=seconds)] if audio else [])
    ffmpeg(*inputs, *video_args, *(['-c:a', 'aac', '-b:a', '64k'] if audio else []), '-pix_fmt', 'yuv420p', *BITEXACT, path)
    return path


def boxes(data, start=0, end=None):
    end = len(data) if end is None else end
    i = start
    while i + 8 <= end:
        size, kind = struct.unpack('>I4s', data[i:i + 8])
        header = 8
        if size == 1:
            size, header = struct.unpack('>Q', data[i + 8:i + 16])[0], 16
        assert size >= header, f'{kind} at {i}: size {size}'
        yield i, size, header, kind
        i += size


CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'stbl', b'edts', b'moof', b'traf', b'mvex'}


def find(data, kind, start=0, end=None):
    for offset, size, header, found in boxes(data, start, end):
        if found == kind:
            yield offset, size, header
        if found in CONTAINERS:
            yield from find(data, kind, offset + header, offset + size)


def edit_lists(path):
    data = path.read_bytes()
    lists = []
    for offset, _, header in find(data, b'elst'):
        version = data[offset + header]
        count, = struct.unpack('>I', data[offset + header + 4:offset + header + 8])
        entry = '>QqhH' if version else '>IihH'
        width = struct.calcsize(entry)
        lists.append([dict(zip(('segment_duration', 'media_time', 'rate', 'rate_fraction'),
                               struct.unpack(entry, data[offset + header + 8 + i * width:offset + header + 8 + (i + 1) * width])))
                      for i in range(count)])
    return lists


# --- steps ---

def editlist():
    out = video / 'edge_case'
    src = source()
    delayed, skipped = out / 'mp4_edit_list_empty_edit_1s_delay.mp4', out / 'mp4_edit_list_media_time_skips_0.5s_negative_start.mp4'
    ffmpeg('-itsoffset', '1', '-i', src, '-c', 'copy', *BITEXACT, delayed)
    ffmpeg('-ss', '0.5', '-i', src, '-c', 'copy', *BITEXACT, skipped)
    results = {}
    for path, what in ((delayed, 'all streams start 1 s late: empty edit (media_time -1) then the media'),
                       (skipped, 'stream copy from 0.5 s: the GOP starts at 0, the edit list hides the first 0.5 s (packets with negative pts)')):
        probe = ffprobe_json(path, '-show_entries', 'stream=codec_type,start_time,duration')
        results[path.name] = {'what': what, 'elst per track (movie/media timescale units)': edit_lists(path),
                              'ffprobe start_time per stream': {s['codec_type']: s.get('start_time') for s in probe['streams']}}
    merge_expected(out / 'expected.json', results)
    return results


def nal_headers(annexb):
    i = annexb.find(b'\x00\x00\x01')
    while i != -1:
        yield annexb[i + 3]
        i = annexb.find(b'\x00\x00\x01', i + 3)


def recovery_point_sei(path):
    data = path.read_bytes()
    return any(data[i + 3] & 0x1F == 6 and data[i + 4] == 6 for i in range(len(data) - 5) if data[i:i + 3] == b'\x00\x00\x01')


def gop():
    out = video / 'edge_case'
    results = {}
    params = 'open-gop=1:bframes=3:b-pyramid=normal:keyint=25:min-keyint=25:scenecut=0'
    for extension in ('mkv', 'ts'):
        path = out / f'h264_open_gop_bframes_3.{extension}'
        ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-c:v', 'libx264', '-x264-params', params, *SMALL, '-pix_fmt', 'yuv420p',
               *BITEXACT, path)
        frames = ffprobe_json(path, '-select_streams', 'v', '-show_entries', 'frame=pict_type,key_frame', '-read_intervals', '%+#30')['frames']
        ffmpeg('-i', path, '-c:v', 'copy', '-bsf:v', 'h264_mp4toannexb', '-f', 'h264', tmp / 'gop.h264')
        nal_types = [b & 0x1F for b in nal_headers((tmp / 'gop.h264').read_bytes())]
        results[path.name] = {'x264-params': params, 'first 30 frames, presentation order (* = key frame)':
                              ''.join(f['pict_type'] + ('*' if f['key_frame'] else '') for f in frames),
                              'IDR slices (NAL 5)': nal_types.count(5), 'recovery point SEI present': recovery_point_sei(tmp / 'gop.h264'),
                              'reading': 'one IDR, later I-frames are non-IDR with recovery points: open GOP'}
    merge_expected(out / 'expected.json', results)
    return results


def grain():
    out = video / 'edge_case'
    path = out / 'av1_film_grain_synthesis_8.mp4'
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-c:v', 'libsvtav1', '-svtav1-params', 'film-grain=8', '-crf', '40', '-preset', '8',
           '-pix_fmt', 'yuv420p', *BITEXACT, path)
    frame = ffprobe_json(path, '-export_side_data', 'film_grain', '-select_streams', 'v', '-show_frames', '-read_intervals', '%+#1')['frames'][0]
    side = [entry.get('side_data_type') for entry in frame.get('side_data_list', [])]
    results = {path.name: {'encoder': 'SVT-AV1 film-grain=8 (denoise, then grain parameters in the sequence)',
                           'ffprobe frame 0 side data with -export_side_data film_grain': side}}
    merge_expected(out / 'expected.json', results)
    return results


def mkv():
    metadata, edge = video / 'metadata', video / 'edge_case'
    src = source(name='src.mkv')
    ass = tmp / 'subs.ass'
    ass.write_text('[Script Info]\nScriptType: v4.00+\nPlayResX: 320\nPlayResY: 240\n\n[V4+ Styles]\n'
                   'Format: Name, Fontname, Fontsize, PrimaryColour, OutlineColour, BorderStyle, Outline, Shadow, Alignment, MarginV\n'
                   'Style: Default,Test Files,40,&H00FFFFFF,&H00000000,1,2,0,2,20\n\n[Events]\n'
                   'Format: Layer, Start, End, Style, Text\n'
                   'Dialogue: 0,0:00:00.00,0:00:01.00,Default,TEST FILES 1\nDialogue: 0,0:00:01.00,0:00:02.00,Default,TEST FILES 2\n')
    chapters = tmp / 'chapters.xml'
    chapters.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE Chapters SYSTEM "matroskachapters.dtd">\n<Chapters><EditionEntry>'
                        '<EditionFlagOrdered>1</EditionFlagOrdered><EditionFlagDefault>1</EditionFlagDefault><EditionUID>1</EditionUID>'
                        '<ChapterAtom><ChapterUID>11</ChapterUID><ChapterTimeStart>00:00:01.000000000</ChapterTimeStart>'
                        '<ChapterTimeEnd>00:00:02.000000000</ChapterTimeEnd><ChapterDisplay><ChapterString>plays first: 1-2 s</ChapterString>'
                        '<ChapterLanguage>eng</ChapterLanguage></ChapterDisplay></ChapterAtom>'
                        '<ChapterAtom><ChapterUID>12</ChapterUID><ChapterTimeStart>00:00:00.000000000</ChapterTimeStart>'
                        '<ChapterTimeEnd>00:00:01.000000000</ChapterTimeEnd><ChapterDisplay><ChapterString>plays second: 0-1 s</ChapterString>'
                        '<ChapterLanguage>eng</ChapterLanguage></ChapterDisplay></ChapterAtom></EditionEntry></Chapters>\n')
    fonts = metadata / 'mkv_attached_font_ass_ordered_chapters.mkv'
    run('mkvmerge', '--deterministic', '20130624', '--no-date', '-o', fonts, src, '--language', '0:eng', ass,
        '--attachment-mime-type', 'font/ttf', '--attachment-name', 'test_files.ttf', '--attach-file', repo / 'font' / 'test_files.ttf',
        '--chapters', chapters)
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-filter_complex', '[0]split[l][r];[r]negate[n];[l][n]hstack', '-c:v', 'libx264',
           '-x264-params', 'frame-packing=3', *SMALL, '-pix_fmt', 'yuv420p', *BITEXACT, tmp / 'sbs.mp4')
    stereo_mp4 = edge / 'stereo_side_by_side_h264_frame_packing_sei.mp4'
    shutil.copyfile(tmp / 'sbs.mp4', stereo_mp4)
    stereo_mkv = edge / 'stereo_side_by_side_mkv_stereomode.mkv'
    run('mkvmerge', '--deterministic', '20130624', '--no-date', '-o', stereo_mkv, '--stereo-mode', '0:side_by_side_left_first', tmp / 'sbs.mp4')
    results = {}
    info = run('mkvinfo', fonts).stdout
    results[fonts.name] = {'mkvinfo': [line.strip(' |+') for line in info.splitlines()
                                       if any(k in line.lower() for k in ('ordered', 'file name', 'mime type', 'chapter string', 'codec id'))],
                           'ASS style font': 'Test Files (only digits, space and E F I L S T), text "TEST FILES 1" / "TEST FILES 2"',
                           'ordered edition plays': ['1-2 s', '0-1 s']}
    results[stereo_mkv.name] = {'mkvinfo': [line.strip(' |+') for line in run('mkvinfo', stereo_mkv).stdout.splitlines() if 'stereo' in line.lower()],
                                'layout': 'left eye: test pattern, right eye: negated pattern'}
    frame = ffprobe_json(stereo_mp4, '-select_streams', 'v', '-show_frames', '-read_intervals', '%+#1')['frames'][0]
    results[stereo_mp4.name] = {'x264': 'frame-packing=3 (side by side)',
                                'ffprobe frame 0 side data': [s.get('side_data_type') + ' ' + str(s.get('type', '')) for s in frame.get('side_data_list', [])]}
    merge_expected(metadata / 'expected.json', {fonts.name: results.pop(fonts.name)})
    merge_expected(edge / 'expected.json', results)
    return results


def location():
    out = video / 'metadata'
    src = source()
    mp4, mov = out / 'gps_udta_xyz_oslo.mp4', out / 'gps_quicktime_location_iso6709_oslo.mov'
    ffmpeg('-i', src, '-c', 'copy', *BITEXACT, '-metadata', 'location=+59.9133+010.7389/', mp4)
    ffmpeg('-i', src, '-c', 'copy', *BITEXACT, '-movflags', 'use_metadata_tags',
           '-metadata', 'com.apple.quicktime.location.ISO6709=+59.9133+010.7389+023.000/', mov)
    results = {}
    for path, box in ((mp4, 'udta/©xyz'), (mov, 'meta/keys mdta com.apple.quicktime.location.ISO6709')):
        tags = ffprobe_json(path, '-show_entries', 'format_tags')['format'].get('tags', {})
        results[path.name] = {'box': box, 'ffprobe format tags': {k: v for k, v in tags.items() if 'location' in k.lower()}}
    merge_expected(out / 'expected.json', results)
    return results


def pes_pts(ts, stream_id):
    values = []
    for i in range(0, len(ts) - 187, 188):
        packet = ts[i:i + 188]
        if packet[0] != 0x47 or not packet[1] & 0x40:
            continue
        start = 4 + (1 + packet[4] if packet[3] & 0x20 else 0)
        pes = packet[start:]
        if pes[:3] == b'\x00\x00\x01' and pes[3] == stream_id and pes[7] & 0x80:
            b = pes[9:14]
            values.append((b[0] >> 1 & 7) << 30 | b[1] << 22 | (b[2] >> 1) << 15 | b[3] << 7 | b[4] >> 1)
    return values


def tswrap():
    out = video / 'edge_case'
    path = out / 'mpegts_pts_33bit_wrap_at_0.72s.ts'
    offset = 95443  # 2^33 / 90000 = 95443.7177 s
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-f', 'lavfi', '-i', TONE.format(d=2), '-c:v', 'libx264', *SMALL, '-c:a', 'aac',
           '-pix_fmt', 'yuv420p', '-output_ts_offset', offset, '-mpegts_copyts', '1', *BITEXACT, path)
    pts = pes_pts(path.read_bytes(), 0xE0)  # ffprobe unwraps PTS itself, so read the PES headers
    wrap = next(i for i in range(1, len(pts)) if pts[i] < pts[i - 1] - (1 << 32))
    unwrapped = [p['pts'] for p in ffprobe_json(path, '-select_streams', 'v', '-show_entries', 'packet=pts')['packets']]
    results = {path.name: {'output_ts_offset s': offset, 'wrap at 90 kHz': 1 << 33, 'video PES': len(pts),
                           'raw PES PTS before and after the wrap (index, pts)': [[wrap - 1, pts[wrap - 1]], [wrap, pts[wrap]]],
                           'ffprobe packet pts (unwrapped by libavformat), max': max(unwrapped),
                           'ffprobe format duration': ffprobe_json(path, '-show_entries', 'format=duration')['format']['duration']}}
    merge_expected(out / 'expected.json', results)
    return results


def cenc():
    out = video / 'streaming' / 'dash_cenc_clearkey'
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    src = source(seconds=4, video_args=('-c:v', 'libx264', '-g', '25', '-keyint_min', '25', '-sc_threshold', '0', *SMALL))
    run('packager', f'in={src},stream=video,init_segment=video_init.mp4,segment_template=video_$Number$.m4s',
        f'in={src},stream=audio,init_segment=audio_init.mp4,segment_template=audio_$Number$.m4s',
        '--enable_raw_key_encryption', '--keys', f'label=:key_id={KID}:key={KEY}', '--iv', IV, '--protection_scheme', 'cenc',
        '--protection_systems', 'CommonSystem', '--clear_lead', '0', '--segment_duration', '1', '--mpd_output', 'manifest.mpd', cwd=out)
    joined = tmp / 'video_joined.mp4'
    joined.write_bytes((out / 'video_init.mp4').read_bytes() + b''.join(
        (out / f'video_{n}.m4s').read_bytes() for n in range(1, 1 + len(list(out.glob('video_*.m4s'))))))
    with_key = subprocess.run(['ffmpeg', '-v', 'error', '-decryption_key', KEY, '-i', str(joined), '-f', 'framemd5', '-'],
                              capture_output=True, text=True)
    without_key = subprocess.run(['ffmpeg', '-v', 'error', '-i', str(joined), '-f', 'null', '-'], capture_output=True, text=True)
    mpd = (out / 'manifest.mpd').read_text()
    results = {'manifest.mpd': {
        'scheme': 'CENC AES-128-CTR, clear lead 0, 1 s segments', 'key_id': KID, 'key': KEY, 'iv': IV,
        'ClearKey license (JWK)': {'keys': [{'kty': 'oct', 'kid': b64url(KID), 'k': b64url(KEY)}]},
        'ContentProtection schemes in MPD': sorted(set(re.findall(r'<ContentProtection[^>]*schemeIdUri="([^"]+)"', mpd))),
        'ffmpeg -decryption_key: decoded video frames': sum(1 for line in with_key.stdout.splitlines() if line and not line.startswith('#')),
        'ffmpeg without key: errors': len(without_key.stderr.splitlines()),
        'files': sorted(p.name for p in out.iterdir())}}
    merge_expected(video / 'streaming' / 'expected.json', {'dash_cenc_clearkey/manifest.mpd': results['manifest.mpd']})
    return results


def dvd():
    out = video / 'type' / 'dvd_video_ts'
    if out.exists():
        shutil.rmtree(out)
    mpg = tmp / 'dvd.mpg'
    ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=720x576:rate=25:duration=2', '-f', 'lavfi', '-i', TONE.format(d=2), '-target', 'pal-dvd',
           '-b:v', '1500k', '-aspect', '4:3', *BITEXACT, mpg)
    env = {**os.environ, 'VIDEO_FORMAT': 'PAL'}
    run('dvdauthor', '-o', out, '-t', mpg, env=env)
    run('dvdauthor', '-o', out, '-T', env=env)
    files = sorted(str(p.relative_to(out)) for p in out.rglob('*') if p.is_file())
    probe = ffprobe_json(out / 'VIDEO_TS' / 'VTS_01_1.VOB', '-show_entries', 'stream=codec_name,width,height:format=duration')
    results = {'dvd_video_ts/VIDEO_TS': {'files': files, 'VTS_01_1.VOB ffprobe': probe, 'note': 'AUDIO_TS is empty and not stored (git keeps no empty dirs)'}}
    merge_expected(video / 'type' / 'expected.json', results)
    return results


def avif():
    out = video / 'type'
    y4m = tmp / 'frames.y4m'
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-pix_fmt', 'yuv420p', y4m)
    path = out / 'testsrc_320x240_2s_avif_image_sequence.avif'
    run('avifenc', '--fps', '25', '-q', '50', '-s', '8', '-j', '1', y4m, path)
    probe = ffprobe_json(path, '-count_frames', '-show_entries', 'stream=codec_name,nb_read_frames,r_frame_rate:format=format_name,duration')
    av1 = ffprobe_json(out / 'testsrc_320x240_2s_av1_opus.mp4', '-count_frames', '-select_streams', 'v',
                       '-show_entries', 'stream=codec_name,nb_read_frames,r_frame_rate:format=format_name,duration')
    results = {path.name: {'what': 'AVIF image sequence (avis brand) of the same 2 s testsrc2 as testsrc_320x240_2s_av1_opus.mp4',
                           'ffprobe': probe, 'ffprobe of the AV1 MP4': av1, 'file': run('file', '-b', path).stdout.strip()}}
    merge_expected(out / 'expected.json', results)
    return results


def llhls():
    out = video / 'streaming' / 'll_hls'
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    media = out / 'll_hls_video.mp4'
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=4), '-c:v', 'libx264', '-g', '25', '-keyint_min', '25', '-sc_threshold', '0', '-bf', '0',
           *SMALL, '-pix_fmt', 'yuv420p', '-movflags', '+frag_keyframe+empty_moov+default_base_moof', '-frag_duration', '320000',
           *BITEXACT, media)
    data = media.read_bytes()
    top = list(boxes(data))
    init_end = next(offset for offset, _, _, kind in top if kind == b'moof')
    mdhd, _, header = next(find(data, b'mdhd'))
    timescale, = struct.unpack('>I', data[mdhd + header + (20 if data[mdhd + header] else 12):][:4])
    parts = []
    for offset, size, header, kind in top:
        if kind == b'moof':
            tfdt, _, tfdt_header = next(find(data, b'tfdt', offset, offset + size))
            version = data[tfdt + tfdt_header]
            start, = struct.unpack('>Q' if version else '>I', data[tfdt + tfdt_header + 4:tfdt + tfdt_header + (12 if version else 8)])
            parts.append({'offset': offset, 'start': start / timescale})
        elif kind == b'mdat':
            parts[-1]['length'] = offset + size - parts[-1]['offset']
    total = 4.0
    for part, following in zip(parts, parts[1:] + [{'start': total}]):
        part['duration'] = round(following['start'] - part['start'], 5)
        part['independent'] = abs(part['start'] - round(part['start'])) < 1e-6
    segments = []
    for part in parts:
        if part['independent'] or not segments:
            segments.append([])
        segments[-1].append(part)
    part_target = max(p['duration'] for p in parts)

    def playlist(ended):
        lines = ['#EXTM3U', '#EXT-X-VERSION:9', '#EXT-X-TARGETDURATION:1',
                 f'#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES,PART-HOLD-BACK={3 * part_target:.3f},CAN-SKIP-UNTIL=6.0',
                 f'#EXT-X-PART-INF:PART-TARGET={part_target:.3f}', '#EXT-X-MEDIA-SEQUENCE:0',
                 f'#EXT-X-MAP:URI="{media.name}",BYTERANGE="{init_end}@0"', '#EXT-X-PROGRAM-DATE-TIME:2013-06-24T12:00:00.000Z']
        for segment in segments:
            for part in segment:
                lines.append(f'#EXT-X-PART:DURATION={part["duration"]:.5f},URI="{media.name}",BYTERANGE="{part["length"]}@{part["offset"]}"'
                             + (',INDEPENDENT=YES' if part['independent'] else ''))
            length = sum(p['length'] for p in segment)
            lines += [f'#EXTINF:{sum(p["duration"] for p in segment):.5f},', f'#EXT-X-BYTERANGE:{length}@{segment[0]["offset"]}', media.name]
        lines += ['#EXT-X-ENDLIST'] if ended else ['#EXT-X-PRELOAD-HINT:TYPE=PART,URI="ll_hls_video_next_part.mp4"']
        return '\n'.join(lines) + '\n'
    (out / 'll_hls_ended.m3u8').write_text(playlist(True))
    (out / 'll_hls_live_snapshot_preload_hint.m3u8').write_text(playlist(False))
    decoded = subprocess.run(['ffmpeg', '-v', 'error', '-i', str(out / 'll_hls_ended.m3u8'), '-f', 'framemd5', '-'], capture_output=True, text=True,
                             timeout=60)
    results = {'ll_hls/ll_hls_ended.m3u8': {
        'segments': len(segments), 'parts': len(parts), 'PART-TARGET': round(part_target, 3),
        'ffmpeg frames decoded (ffmpeg ignores EXT-X-PART, uses the segment byte ranges)':
        sum(1 for line in decoded.stdout.splitlines() if line and not line.startswith('#')), 'ffmpeg errors': decoded.stderr.strip()[:300]},
        'll_hls/ll_hls_live_snapshot_preload_hint.m3u8': {'what': 'same without ENDLIST, with EXT-X-PRELOAD-HINT for a part that does not exist yet',
                                                          'ffmpeg': 'not run: a live playlist is reloaded forever'}}
    merge_expected(video / 'streaming' / 'expected.json', results)
    return results


STEPS = {'editlist': editlist, 'gop': gop, 'grain': grain, 'mkv': mkv, 'location': location, 'tswrap': tswrap, 'cenc': cenc, 'dvd': dvd,
         'avif': avif, 'llhls': llhls}

if __name__ == '__main__':
    failed = []
    for name in sys.argv[1:] or STEPS:
        print(f'== {name}', flush=True)
        try:
            print(json.dumps(STEPS[name](), indent=1, ensure_ascii=False, default=str)[:2500], flush=True)
        except subprocess.CalledProcessError as error:
            failed.append(name)
            print(f'FAILED {name}: exit {error.returncode}: {error.cmd}\n{(error.stderr or "")[-2000:]}\n{(error.stdout or "")[-500:]}', flush=True)
        except (AssertionError, FileNotFoundError, KeyError, StopIteration, ValueError, IndexError, subprocess.TimeoutExpired) as error:
            failed.append(name)
            print(f'FAILED {name}: {type(error).__name__}: {error}\n{traceback.format_exc()[-1500:]}', flush=True)
    shutil.rmtree(tmp)
    if failed:
        print('failed steps:', ' '.join(failed))
        sys.exit(1)
