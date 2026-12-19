#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["imageio-ffmpeg"]
# ///
# Hostile containers and playlists, by hand from the files in */type/:
# video/edge_case/hostile/: HLS playlists whose segment, key or init-map URI is a local file, a path traversal or a cloud metadata URL;
#   MKV with 50000 nested SimpleTags, CodecPrivate of unknown size and of 1 TiB; MP4 with stsz count 0xFFFFFFFF, a size-0 box inside
#   moov and a largesize-0 box (zero-length loop); AVI whose avih/strf claim 65535x65535.
# sound/edge_case/hostile/: FLAC and Ogg Vorbis/Opus with comment vendor length and comment count 0xFFFFFFFF.
# ffmpeg's reaction per file (own process, 20 s limit) in expected.json; playlists with network URIs are not run.
import json
import re
import struct
import subprocess
from pathlib import Path

import imageio_ffmpeg

repo = Path(__file__).resolve().parent.parent.parent
video_out = repo / 'video' / 'edge_case' / 'hostile'
sound_out = repo / 'sound' / 'edge_case' / 'hostile'
FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
TIMEOUT = 20
written = {video_out: {}, sound_out: {}}


def write(directory, name, data, note, run_ffmpeg=True):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data.encode() if isinstance(data, str) else data)
    written[directory][name] = (note, run_ffmpeg)


# --- HLS ---

def hls():
    def playlist(*lines):
        return '\n'.join(('#EXTM3U', '#EXT-X-VERSION:7', '#EXT-X-TARGETDURATION:2', '#EXT-X-MEDIA-SEQUENCE:0', *lines, '#EXT-X-ENDLIST', ''))
    segment = '../../type/testsrc_320x240_2s_h264_aac.ts'
    write(video_out, 'hls_segment_file_uri_etc_passwd.m3u8', playlist('#EXTINF:2.0,', 'file:///etc/passwd'),
          'segment URI file:///etc/passwd')
    write(video_out, 'hls_segment_relative_path_traversal.m3u8', playlist('#EXTINF:2.0,', '../../../../../../../../../../etc/passwd'),
          'segment URI ../ x10 + etc/passwd')
    write(video_out, 'hls_key_uri_file_etc_passwd.m3u8',
          playlist('#EXT-X-KEY:METHOD=AES-128,URI="file:///etc/passwd",IV=0x00000000000000000000000000000000', '#EXTINF:2.0,', segment),
          f'AES-128 key URI file:///etc/passwd; segment is the real {segment}')
    write(video_out, 'hls_segment_cloud_metadata_url.m3u8',
          playlist('#EXTINF:2.0,', 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'),
          'segment URI is the cloud instance metadata endpoint (SSRF)', run_ffmpeg=False)
    write(video_out, 'hls_map_uri_cloud_metadata_url.m3u8',
          playlist('#EXT-X-MAP:URI="http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"',
                   '#EXTINF:2.0,', 'segment0.m4s'),
          'fMP4 init segment (EXT-X-MAP) URI is the GCP metadata token endpoint (SSRF)', run_ffmpeg=False)


# --- Matroska ---

def ebml_id(value):
    return value.to_bytes((value.bit_length() + 7) // 8, 'big')


def vint(value, length=8):
    return (value | 1 << (7 * length)).to_bytes(length, 'big')


UNKNOWN = b'\x01\xff\xff\xff\xff\xff\xff\xff'


def element(eid, payload, size=None):
    if isinstance(payload, int):
        payload = payload.to_bytes(max(1, (payload.bit_length() + 7) // 8), 'big')
    elif isinstance(payload, str):
        payload = payload.encode()
    return ebml_id(eid) + (size if size is not None else vint(len(payload))) + payload


def mkv(track_extra=b'', tags=b''):
    header = element(0x1A45DFA3, element(0x4286, 1) + element(0x42F7, 1) + element(0x42F2, 4) + element(0x42F3, 8)
                     + element(0x4282, 'matroska') + element(0x4287, 4) + element(0x4285, 2))
    info = element(0x1549A966, element(0x2AD7B1, 1000000) + element(0x4D80, 'test_files hostile.py') + element(0x5741, 'test_files hostile.py'))
    track = element(0xAE, element(0xD7, 1) + element(0x73C5, 1) + element(0x83, 1) + element(0x86, 'V_MPEG4/ISO/AVC') + track_extra
                    + element(0xE0, element(0xB0, 320) + element(0xBA, 240)))
    return header + element(0x18538067, info + element(0x1654AE6B, track) + tags, size=UNKNOWN)


def matroska():
    depth = 50000
    innermost, name = element(0x45A3, 'DEEPEST') + element(0x4487, 'nested SimpleTag'), element(0x45A3, 'N')
    prefixes, length = [], len(innermost)
    for _ in range(depth):  # outermost first after reversing; building by concatenation would be quadratic
        payload = len(name) + length
        prefixes.append(ebml_id(0x67C8) + vint(payload) + name)
        length = len(prefixes[-1]) - len(name) + payload
    inner = b''.join(reversed(prefixes)) + innermost
    tags = element(0x1254C367, element(0x7373, element(0x63C0, b'') + inner))
    write(video_out, f'mkv_simpletag_nested_{depth}_deep.mkv', mkv(tags=tags),
          f'Tags with {depth} SimpleTags nested in each other (allowed recursion; recursive parsers overflow the stack)')
    write(video_out, 'mkv_codecprivate_unknown_size.mkv', mkv(track_extra=element(0x63A2, b'\x01\x64\x00\x1f', size=UNKNOWN)),
          'CodecPrivate (binary) with the unknown-size marker, only valid for master elements')
    write(video_out, 'mkv_codecprivate_claims_1tib.mkv', mkv(track_extra=element(0x63A2, b'\x01\x64\x00\x1f', size=vint(1 << 40))),
          'CodecPrivate declares 1 TiB, 4 bytes follow')


# --- MP4 ---

def boxes(data, start, end):
    i = start
    while i < end:
        size, kind = struct.unpack('>I4s', data[i:i + 8])
        assert size >= 8, f'box {kind} at {i} has size {size}: walk only unmodified files'
        yield i, size, kind
        i += size


CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'stbl', b'edts', b'udta', b'dinf'}


def find_boxes(data, kind, start=0, end=None):
    end = len(data) if end is None else end
    for offset, size, found in boxes(data, start, end):
        if found == kind:
            yield offset, size
        if found in CONTAINERS:
            yield from find_boxes(data, kind, offset + 8, offset + size)


def insert_in_moov(data, payload):
    """Insert payload at the start of moov and shift stco chunk offsets (moov precedes mdat here)."""
    data = bytearray(data)
    moov, moov_size = next(find_boxes(data, b'moov'))
    stco = [offset + len(payload) for offset, _ in find_boxes(data, b'stco')]  # all inside moov, after the insertion point
    data[moov:moov + 4] = struct.pack('>I', moov_size + len(payload))
    data[moov + 8:moov + 8] = payload
    for offset in stco:
        count, = struct.unpack('>I', data[offset + 12:offset + 16])
        for i in range(count):
            at = offset + 16 + 4 * i
            data[at:at + 4] = struct.pack('>I', struct.unpack('>I', data[at:at + 4])[0] + len(payload))
    return bytes(data)


def mp4():
    source = (repo / 'video' / 'type' / 'testsrc_320x240_2s_h264_aac.mp4').read_bytes()
    assert not list(find_boxes(source, b'co64'))
    data = bytearray(source)
    stsz, _ = next(find_boxes(data, b'stsz'))
    sample_size, count = struct.unpack('>II', data[stsz + 12:stsz + 20])
    assert sample_size == 0
    data[stsz + 16:stsz + 20] = struct.pack('>I', 0xFFFFFFFF)
    write(video_out, 'mp4_stsz_sample_count_0xffffffff.mp4', bytes(data),
          f'video stsz sample_count {count} -> 0xFFFFFFFF with per-sample sizes (16 GiB table), table unchanged')
    write(video_out, 'mp4_box_size_0_inside_moov.mp4', insert_in_moov(source, struct.pack('>I4s', 0, b'free')),
          'free box with size 0 as first child of moov ("extends to end of file", only valid at top level)')
    write(video_out, 'mp4_box_largesize_0_loop_inside_moov.mp4', insert_in_moov(source, struct.pack('>I4sQ', 1, b'free', 0)),
          'free box with size 1 and largesize 0: a parser that advances by the box size never moves')


# --- AVI ---

def avi():
    data = bytearray((repo / 'video' / 'type' / 'testsrc_320x240_2s_mjpeg_pcm.avi').read_bytes())
    avih = data.index(b'avih') + 8
    assert struct.unpack('<II', data[avih + 32:avih + 40]) == (320, 240)
    data[avih + 32:avih + 40] = struct.pack('<II', 65535, 65535)
    strf = data.index(b'strf') + 8
    assert struct.unpack('<ii', data[strf + 4:strf + 12]) == (320, 240)
    data[strf + 4:strf + 12] = struct.pack('<ii', 65535, 65535)
    write(video_out, 'avi_header_65535x65535_mjpeg_320x240.avi', bytes(data),
          'avih and strf BITMAPINFOHEADER claim 65535x65535 (16 GiB RGBA frame); the MJPEG frames are 320x240')


# --- FLAC / Ogg comments ---

def flac():
    data = (repo / 'sound' / 'type' / 'sine_440hz_1s.flac').read_bytes()
    assert data[:4] == b'fLaC'
    i = 4
    while True:
        header, length = data[i], int.from_bytes(data[i + 1:i + 4], 'big')
        if header & 0x7F == 4:
            break
        assert not header & 0x80, 'no VORBIS_COMMENT block'
        i += 4 + length
    vendor = i + 4
    vendor_length, = struct.unpack('<I', data[vendor:vendor + 4])
    count_at = vendor + 4 + vendor_length
    for name, at, note in (('flac_comment_vendor_length_0xffffffff.flac', vendor, 'VORBIS_COMMENT vendor_length 0xFFFFFFFF'),
                           ('flac_comment_count_0xffffffff.flac', count_at, 'VORBIS_COMMENT comment count 0xFFFFFFFF')):
        patched = bytearray(data)
        patched[at:at + 4] = struct.pack('<I', 0xFFFFFFFF)
        write(sound_out, name, bytes(patched), f'{note}; block length unchanged')


def ogg_crc(page):
    crc = 0
    for byte in page:
        crc ^= byte << 24
        for _ in range(8):
            crc = (crc << 1 ^ 0x04C11DB7 if crc & 0x80000000 else crc << 1) & 0xFFFFFFFF
    return crc


def ogg_patch(data, marker, field):
    """Overwrite a u32 in the comment header packet ('vendor' length or comment 'count') and fix that page's CRC."""
    data = bytearray(data)
    packet = data.index(marker) + len(marker)
    vendor_length, = struct.unpack('<I', data[packet:packet + 4])
    at = packet if field == 'vendor' else packet + 4 + vendor_length
    data[at:at + 4] = struct.pack('<I', 0xFFFFFFFF)
    page = data.rindex(b'OggS', 0, packet)
    segments = data[page + 26]
    length = 27 + segments + sum(data[page + 27:page + 27 + segments])
    assert page + length > at + 4, 'field is not in the first page of the comment packet'
    data[page + 22:page + 26] = b'\0\0\0\0'
    data[page + 22:page + 26] = struct.pack('<I', ogg_crc(data[page:page + length]))
    return bytes(data)


def ogg():
    vorbis = (repo / 'sound' / 'type' / 'sine_440hz_1s_vorbis.ogg').read_bytes()
    opus = (repo / 'sound' / 'type' / 'sine_440hz_1s.opus').read_bytes()
    first_page = bytearray(vorbis[:27 + vorbis[26] + sum(vorbis[27:27 + vorbis[26]])])
    stored = bytes(first_page[22:26])
    first_page[22:26] = b'\0\0\0\0'
    assert struct.pack('<I', ogg_crc(first_page)) == stored, 'Ogg CRC implementation'
    write(sound_out, 'ogg_vorbis_comment_vendor_length_0xffffffff.ogg', ogg_patch(vorbis, b'\x03vorbis', 'vendor'),
          'Vorbis comment header vendor_length 0xFFFFFFFF, page CRC valid')
    write(sound_out, 'opus_tags_comment_count_0xffffffff.opus', ogg_patch(opus, b'OpusTags', 'count'),
          'OpusTags comment count 0xFFFFFFFF, page CRC valid')


def ffmpeg_outcome(path):
    try:
        proc = subprocess.run([FFMPEG, '-nostdin', '-v', 'error', '-i', str(path), '-f', 'null', '-'], capture_output=True, text=True,
                              errors='replace', timeout=TIMEOUT, cwd=path.parent)
    except subprocess.TimeoutExpired:
        return f'timeout > {TIMEOUT} s'
    lines = [re.sub(r' @ 0x[0-9a-f]+', '', line).replace(str(path.parent) + '/', '').replace(str(repo), '<repo>')[:200]
             for line in proc.stderr.splitlines() if line.strip()]  # heap addresses differ per run
    return {'exit': proc.returncode, 'stderr lines': len(lines), 'first': lines[:3], 'last': lines[-1:] if len(lines) > 3 else []}


if __name__ == '__main__':
    for step in (hls, matroska, mp4, avi, flac, ogg):
        step()
    version = subprocess.run([FFMPEG, '-version'], capture_output=True, text=True).stdout.split()[2]
    for directory, files in written.items():
        expected = {}
        for name, (note, run_ffmpeg) in files.items():
            expected[name] = {'what': note, f'ffmpeg {version} -i ... -f null -': ffmpeg_outcome(directory / name) if run_ffmpeg
                              else 'not run: the URI is a network endpoint'}
            print(name, json.dumps(expected[name][f'ffmpeg {version} -i ... -f null -'])[:300])
        (directory / 'expected.json').write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')
