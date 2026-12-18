#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["imageio-ffmpeg"]
# ///
# A/V sync, vertical, 4K, HLG, Dolby Vision 8.1, VVC; chapters, cover art, CEA-608 captions, 360 (spherical V1 and V2),
# timecode (MOV, MXF). Dolby Vision needs dovi_tool: cargo install --git https://github.com/quietvoid/dovi_tool dovi_tool
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import imageio_ffmpeg

video = Path(__file__).resolve().parent.parent
repo = video.parent
FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
DOVI_TOOL = os.environ.get('DOVI_TOOL') or shutil.which('dovi_tool')
if not DOVI_TOOL:
    raise SystemExit('dovi_tool not found (set DOVI_TOOL or add it to PATH)')
COVER = repo / 'image' / 'type' / 'blue_200x200.png'
TESTSRC = 'testsrc2=size=320x240:rate=25:duration={d}'
TONE = 'sine=frequency=440:duration={d}:sample_rate=48000'
SMALL = ['-crf', '35']  # libx264/libx265: tiny files, the content is a test pattern
BITEXACT = ['-fflags', '+bitexact', '-flags:v', '+bitexact', '-flags:a', '+bitexact', '-map_metadata', '-1']


def ffmpeg(*args):
    subprocess.run([FFMPEG, '-hide_banner', '-loglevel', 'error', '-y', *map(str, args)], check=True)


edge = video / 'edge_case'
metadata = video / 'metadata'
metadata.mkdir(exist_ok=True)

# --- A/V sync: white frame and 1 kHz beep (40 ms) at every full second; and the same with the beep 200 ms late
for name, delay in [('av_sync_flash_and_beep_every_second.mp4', 0), ('av_sync_audio_200ms_late.mp4', 0.2)]:
    ffmpeg('-f', 'lavfi', '-i', "color=black:size=320x240:rate=25:duration=4,drawbox=enable='lt(mod(t,1),0.04)':color=white:t=fill",
           '-f', 'lavfi', '-i', f"aevalsrc='0.5*sin(2*PI*1000*t)*lt(mod(t-{delay},1),0.04)*gte(t,{delay})':s=48000:d=4",
           '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-ac', '1', *BITEXACT, '-movflags', '+faststart', edge / name)

# --- Vertical 9:16, 4K, HLG
ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=360x640:rate=25:duration=1', '-f', 'lavfi', '-i', TONE.format(d=1),
       '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-ac', '1', *BITEXACT, edge / 'h264_vertical_9x16_360x640.mp4')
ffmpeg('-f', 'lavfi', '-i', 'smptehdbars=size=3840x2160:rate=25:duration=0.2', '-c:v', 'libx265', *SMALL, '-tag:v', 'hvc1', '-pix_fmt', 'yuv420p',
       '-x265-params', 'log-level=error', *BITEXACT, edge / 'hevc_4k_3840x2160_smpte_bars.mp4')
ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=1), '-vf', 'format=yuv420p10le', '-c:v', 'libx265', *SMALL, '-tag:v', 'hvc1',
       '-color_primaries', 'bt2020', '-color_trc', 'arib-std-b67', '-colorspace', 'bt2020nc',
       '-x265-params', 'log-level=error:colorprim=bt2020:transfer=arib-std-b67:colormatrix=bt2020nc', *BITEXACT,
       edge / 'hevc_10bit_hlg_bt2020.mp4')

# --- Dolby Vision profile 8.1 (HDR10 base layer + RPU): dovi_tool generates the RPU, libx265 re-encodes the injected
# stream with -dolbyvision and writes RPU NAL units (type 62) and the dvvC configuration box
HDR10_X265 = ('colorprim=bt2020:transfer=smpte2084:colormatrix=bt2020nc:hdr10=1:'
              'master-display=G(13250,34500)B(7500,3000)R(34000,16000)WP(15635,16450)L(10000000,1):max-cll=1000,400')
HDR10_FLAGS = ['-vf', 'format=yuv420p10le', '-color_primaries', 'bt2020', '-color_trc', 'smpte2084', '-colorspace', 'bt2020nc']
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / 'generate.json').write_text(json.dumps({
        'cm_version': 'V40', 'profile': '8.1', 'length': 25, 'source_min_pq': 7, 'source_max_pq': 3079,
        'level6': {'max_display_mastering_luminance': 1000, 'min_display_mastering_luminance': 1,
                   'max_content_light_level': 1000, 'max_frame_average_light_level': 400}}))
    subprocess.run([DOVI_TOOL, 'generate', '-j', tmp / 'generate.json', '-o', tmp / 'rpu.bin'], check=True, stdout=subprocess.DEVNULL)
    ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=1), *HDR10_FLAGS, '-c:v', 'libx265', *SMALL, '-x265-params', f'log-level=error:{HDR10_X265}',
           '-f', 'hevc', tmp / 'base.hevc')
    subprocess.run([DOVI_TOOL, 'inject-rpu', '-i', tmp / 'base.hevc', '-r', tmp / 'rpu.bin', '-o', tmp / 'dv.hevc'], check=True,
                   stdout=subprocess.DEVNULL)
    ffmpeg('-i', tmp / 'dv.hevc', *HDR10_FLAGS, '-c:v', 'libx265', *SMALL, '-dolbyvision', '1', '-tag:v', 'dvh1',
           '-x265-params', f'log-level=error:vbv-maxrate=1000:vbv-bufsize=2000:{HDR10_X265}', '-strict', 'unofficial', *BITEXACT,
           edge / 'hevc_dolby_vision_profile_8.1_hdr10_compatible.mp4')

# --- VVC (H.266)
ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-f', 'lavfi', '-i', TONE.format(d=2), '-vf', 'format=yuv420p10le',
       '-c:v', 'libvvenc', '-preset', 'faster', '-c:a', 'aac', '-ac', '1', *BITEXACT, video / 'type' / 'testsrc_320x240_2s_vvc_aac.mp4')

# --- Chapters (MP4: QuickTime text track + Nero chpl; MKV: EditionEntry)
with tempfile.TemporaryDirectory() as tmp:
    chapters = Path(tmp) / 'chapters.txt'
    chapters.write_text(';FFMETADATA1\ntitle=Chapters\n'
                        '[CHAPTER]\nTIMEBASE=1/1000\nSTART=0\nEND=1000\ntitle=Intro\n'
                        '[CHAPTER]\nTIMEBASE=1/1000\nSTART=1000\nEND=2000\ntitle=Blåbærsyltetøy\n')
    for suffix in ('mp4', 'mkv'):
        ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=2), '-f', 'lavfi', '-i', TONE.format(d=2), '-i', chapters,
               '-map', '0', '-map', '1', '-map_metadata', '2', '-map_chapters', '2', '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', '-c:a', 'aac',
               '-ac', '1', '-fflags', '+bitexact', '-flags:v', '+bitexact', '-flags:a', '+bitexact', metadata / f'chapters.{suffix}')

# --- Cover art: MP4 attached picture (covr), MKV attachment
ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=1), '-f', 'lavfi', '-i', TONE.format(d=1), '-i', COVER,
       '-map', '0', '-map', '1', '-map', '2', '-c:v:0', 'libx264', *SMALL, '-pix_fmt:v:0', 'yuv420p', '-c:v:1', 'png', '-disposition:v:1', 'attached_pic',
       '-c:a', 'aac', '-ac', '1', *BITEXACT, metadata / 'cover_art_attached_pic.mp4')
ffmpeg('-f', 'lavfi', '-i', TESTSRC.format(d=1), '-f', 'lavfi', '-i', TONE.format(d=1), '-attach', COVER,
       '-metadata:s:t', 'mimetype=image/png', '-metadata:s:t', 'filename=cover.png',
       '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-ac', '1', *BITEXACT, metadata / 'cover_art_attachment.mkv')

# --- Timecode: MOV tmcd track 01:00:00;00 drop frame at 29.97, MXF OP1a 10:00:00:00 at 25
ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=320x240:rate=30000/1001:duration=1', '-f', 'lavfi', '-i', TONE.format(d=1),
       '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-ac', '1', '-timecode', '01:00:00;00', *BITEXACT,
       metadata / 'timecode_01h_drop_frame_29.97fps.mov')
ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=720x576:rate=25:duration=0.2', '-f', 'lavfi', '-i', TONE.format(d=0.2),
       '-c:v', 'mpeg2video', '-pix_fmt', 'yuv422p', '-q:v', '20', '-c:a', 'pcm_s16le', '-ac', '1', '-timecode', '10:00:00:00', *BITEXACT,
       metadata / 'timecode_10h_mpeg2_op1a.mxf')


# --- CEA-608 closed captions in H.264 SEI (ATSC A/53 GA94 cc_data), pop-on "Hello CEA-608" from 0 s to 2 s
def odd_parity(byte):
    return byte | (0x80 if bin(byte).count('1') % 2 == 0 else 0)


def pairs_for_text(text):
    data = [odd_parity(ord(c)) for c in text]
    data += [0x80] * (len(data) % 2)
    return [tuple(data[i:i + 2]) for i in range(0, len(data), 2)]


def control(code):
    pair = (odd_parity(code >> 8), odd_parity(code & 0xFF))
    return [pair, pair]  # control codes are sent twice


RCL, ENM, PAC_ROW15, EOC, EDM, NULL = 0x1420, 0x142E, 0x1460, 0x142F, 0x142C, (0x80, 0x80)
FPS = 30000 / 1001
frames = 3 * 30
cc = [NULL] * frames
sequence = control(RCL) + control(ENM) + control(PAC_ROW15) + pairs_for_text('Hello CEA-608') + control(EOC)
cc[:len(sequence)] = sequence
clear_at = round(2 * FPS)
cc[clear_at:clear_at + 2] = control(EDM)


def emulation_prevention(payload):
    out, zeros = bytearray(), 0
    for byte in payload:
        if zeros >= 2 and byte <= 3:
            out.append(3)
            zeros = 0
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


def sei_nal(pair):
    triplets = bytes([0xFC, *pair]) + bytes([0xF9, 0x80, 0x80])  # field 1 data, field 2 padding
    cc_data = bytes([0x40 | 2, 0xFF]) + triplets + b'\xff'
    payload = b'\xb5\x00\x31GA94\x03' + cc_data
    sei = bytes([4, len(payload)]) + payload + b'\x80'  # payload type 4: user_data_registered_itu_t_t35
    return b'\x00\x00\x00\x01\x06' + emulation_prevention(sei)


with tempfile.TemporaryDirectory() as tmp:
    raw = Path(tmp) / 'plain.h264'
    ffmpeg('-f', 'lavfi', '-i', f'testsrc2=size=320x240:rate=30000/1001:duration={frames / FPS}', '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p',
           '-bf', '0', '-bsf:v', 'h264_metadata=aud=insert', *BITEXACT, '-f', 'h264', raw)
    stream = raw.read_bytes()
    aud = b'\x00\x00\x00\x01\x09'
    units = [aud + unit for unit in stream.split(aud) if unit]
    if len(units) != frames:
        raise ValueError(f'expected {frames} access units, got {len(units)}')
    with_cc = Path(tmp) / 'cc.h264'
    out = bytearray()
    for unit, pair in zip(units, cc):
        aud_end = unit.index(b'\x00\x00\x01', 5)  # next start code (3 or 4 bytes) after the AUD; SEI goes there
        aud_end -= unit[aud_end - 1] == 0
        out += unit[:aud_end] + sei_nal(pair) + unit[aud_end:]
    with_cc.write_bytes(bytes(out))
    ffmpeg('-r', '30000/1001', '-i', with_cc, '-c', 'copy', *BITEXACT, metadata / 'cea608_closed_captions_h264.mp4')


# --- 360 video: equirectangular 2:1 with Spherical Video V1 (uuid box + XMP in trak); ffmpeg rewrites it as V2 (sv3d)
def boxes(data, start, end):
    position = start
    while position < end:
        size, kind = struct.unpack_from('>I4s', data, position)
        yield kind, position, size
        position += size


SPHERICAL_UUID = bytes.fromhex('ffcc8263f8554a938814587a02521fdd')
xmp = ('<?xml version="1.0"?><rdf:SphericalVideo xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
       'xmlns:GSpherical="http://ns.google.com/videos/1.0/spherical/"><GSpherical:Spherical>true</GSpherical:Spherical>'
       '<GSpherical:Stitched>true</GSpherical:Stitched><GSpherical:StitchingSoftware>test_files</GSpherical:StitchingSoftware>'
       '<GSpherical:ProjectionType>equirectangular</GSpherical:ProjectionType></rdf:SphericalVideo>').encode()
uuid_box = struct.pack('>I4s', 8 + 16 + len(xmp), b'uuid') + SPHERICAL_UUID + xmp
with tempfile.TemporaryDirectory() as tmp:
    plain = Path(tmp) / 'equirectangular.mp4'
    ffmpeg('-f', 'lavfi', '-i', 'testsrc2=size=640x320:rate=25:duration=1', '-c:v', 'libx264', *SMALL, '-pix_fmt', 'yuv420p', *BITEXACT, plain)
    data = bytearray(plain.read_bytes())
    moov = next((p, s) for k, p, s in boxes(data, 0, len(data)) if k == b'moov')
    if any(k == b'mdat' and p > moov[0] for k, p, _ in boxes(data, 0, len(data))):
        raise ValueError('moov before mdat: chunk offsets would move')
    trak = next((p, s) for k, p, s in boxes(data, moov[0] + 8, moov[0] + moov[1]) if k == b'trak')
    data[trak[0] + trak[1]:trak[0] + trak[1]] = uuid_box
    struct.pack_into('>I', data, trak[0], trak[1] + len(uuid_box))
    struct.pack_into('>I', data, moov[0], moov[1] + len(uuid_box))
    v1 = metadata / 'spherical_360_equirectangular_v1_uuid.mp4'
    v1.write_bytes(bytes(data))
ffmpeg('-i', v1, '-c', 'copy', '-strict', 'unofficial', *BITEXACT, metadata / 'spherical_360_equirectangular_v2_sv3d.mp4')
