#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p tone length type
# Default: static ffmpeg from imageio-ffmpeg (has libvorbis, unlike Homebrew's)
FFMPEG=${FFMPEG:-$(uv run --quiet --with imageio-ffmpeg python -c 'import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())')}

ff() {
  "$FFMPEG" -hide_banner -loglevel error -y "$@"
}

sine() { # frequency duration output [args]
  f=$1 d=$2 o=$3; shift 3
  ff -f lavfi -i "sine=frequency=$f:duration=$d:sample_rate=44100" -ac 1 -fflags +bitexact -map_metadata -1 "$@" "$o"
}

sine 440 1 tone/sine_440hz_1s.wav
sine 1000 1 tone/sine_1000hz_1s.wav
ff -f lavfi -i 'anullsrc=r=44100:cl=mono' -t 1 -fflags +bitexact tone/silence_1s.wav
ff -f lavfi -i 'anoisesrc=d=1:c=white:r=44100:a=0.5:s=1' -fflags +bitexact tone/white_noise_1s.wav
ff -f lavfi -i 'sine=frequency=440:duration=1:sample_rate=44100' -f lavfi -i 'sine=frequency=1000:duration=1:sample_rate=44100' \
  -filter_complex '[0][1]join=inputs=2:channel_layout=stereo' -fflags +bitexact tone/stereo_left_440hz_right_1000hz_1s.wav

ff -f lavfi -i 'anullsrc=r=44100:cl=mono' -t 0 -fflags +bitexact length/sine_440hz_0s.wav
sine 440 0.1 length/sine_440hz_100ms.wav
sine 440 1 length/sine_440hz_1s.wav
sine 440 10 length/sine_440hz_10s.wav

for ext in wav flac aiff mp3 opus m4a; do
  sine 440 1 "type/sine_440hz_1s.$ext"
done
sine 440 1 type/sine_440hz_1s_vorbis.ogg -c:a libvorbis

# Sample formats and rates
mkdir -p sample_format channel metadata edge_case
for codec in pcm_u8 pcm_s16le pcm_s24le pcm_s32le pcm_f32le pcm_f64le pcm_mulaw pcm_alaw adpcm_ima_wav adpcm_ms; do
  sine 440 1 "sample_format/sine_440hz_1s_$codec.wav" -c:a "$codec"
done
for rate in 8000 22050 48000 96000 192000; do
  ff -f lavfi -i "sine=frequency=440:duration=1:sample_rate=$rate" -ac 1 -fflags +bitexact -map_metadata -1 "sample_format/sine_440hz_1s_${rate}hz.wav"
done

# Channels: each channel a different frequency (220, 330, 440, ...)
channels() { # layout count output
  inputs='' filter=''
  i=0
  while [ "$i" -lt "$2" ]; do
    inputs="$inputs -f lavfi -i sine=frequency=$((220 + 110 * i)):duration=1:sample_rate=48000"
    filter="$filter[$i]"
    i=$((i + 1))
  done
  # shellcheck disable=SC2086
  ff $inputs -filter_complex "${filter}join=inputs=$2:channel_layout=$1" -fflags +bitexact -map_metadata -1 "$3"
}
channels 5.1 6 channel/surround_5.1_220hz_to_770hz_1s.wav
channels 7.1 8 channel/surround_7.1_220hz_to_990hz_1s.wav
channels 5.1 6 channel/surround_5.1_1s.ac3
ff -i tone/sine_440hz_1s.wav -af 'pan=stereo|c0=c0|c1=-1*c0' -fflags +bitexact channel/stereo_phase_inverted_cancels_in_mono_1s.wav

# More types
for ext in mp2 ac3 wma au caf w64 tta wv mka; do
  sine 440 1 "type/sine_440hz_1s.$ext"
done
sine 440 1 type/sine_440hz_1s_alac.m4a -c:a alac
sine 440 1 type/sine_440hz_1s.eac3
sine 440 1 type/sine_440hz_1s_s16le.raw -f s16le
python3 - <<'PY'
# Standard MIDI file, format 0: C major scale, 120 bpm
import struct
events = b'\x00\xff\x51\x03\x07\xa1\x20\x00\xc0\x00'
for note in (60, 62, 64, 65, 67, 69, 71, 72):
    events += b'\x00\x90' + bytes([note, 100]) + b'\x83\x60\x80' + bytes([note, 0])
events += b'\x00\xff\x2f\x00'
midi = b'MThd' + struct.pack('>IHHH', 6, 0, 1, 480) + b'MTrk' + struct.pack('>I', len(events)) + events
open('type/c_major_scale.mid', 'wb').write(midi)
PY

# Metadata: tags and cover art
cover=../image/color/yellow_8x8.png
tags='-metadata title=Sine -metadata artist=test_files -metadata album=Tones -metadata date=2013 -metadata track=1/1 -metadata genre=Test -metadata comment=Blåbærsyltetøy'
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav -i "$cover" -map 0 -map 1 -c:v png -disposition:v attached_pic -id3v2_version 4 -write_id3v1 1 $tags -fflags +bitexact metadata/id3v2.4_id3v1_cover.mp3
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav -i "$cover" -map 0 -map 1 -c:v png -disposition:v attached_pic -id3v2_version 3 $tags -fflags +bitexact metadata/id3v2.3_cover.mp3
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav -i "$cover" -map 0 -map 1 -c:v png -disposition:v attached_pic $tags -fflags +bitexact metadata/vorbis_comment_cover.flac
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav -i "$cover" -map 0 -map 1 -c:a aac -c:v png -disposition:v attached_pic $tags -fflags +bitexact metadata/itunes_tags_cover.m4a
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav -c:a libvorbis $tags -fflags +bitexact metadata/vorbis_comment.ogg
# shellcheck disable=SC2086
ff -i tone/sine_440hz_1s.wav $tags -fflags +bitexact metadata/riff_info.wav

# Tones that test hearing, filters and decoders
ff -f lavfi -i 'sine=frequency=10:duration=1:sample_rate=44100' -ac 1 -fflags +bitexact tone/infrasound_10hz_1s.wav
ff -f lavfi -i 'sine=frequency=21000:duration=1:sample_rate=48000' -ac 1 -fflags +bitexact tone/near_ultrasound_21khz_1s.wav
ff -f lavfi -i 'aevalsrc=sin(2*PI*(20+(20000-20)*t/10)*t):s=44100:d=10' -ac 1 -fflags +bitexact tone/sweep_20hz_to_20khz_10s.wav
ff -f lavfi -i 'anoisesrc=d=1:c=pink:r=44100:a=0.5:s=1' -fflags +bitexact tone/pink_noise_1s.wav
ff -f lavfi -i 'sine=frequency=440:duration=1:sample_rate=44100' -af 'volume=8' -ac 1 -fflags +bitexact tone/clipped_440hz_1s.wav
# DTMF "123A": each digit 200 ms tone + 100 ms silence
ff -f lavfi -i "aevalsrc='(lt(mod(t,0.3),0.2))*0.5*(between(t,0,0.3)*(sin(2*PI*697*t)+sin(2*PI*1209*t))+between(t,0.3,0.6)*(sin(2*PI*697*t)+sin(2*PI*1336*t))+between(t,0.6,0.9)*(sin(2*PI*697*t)+sin(2*PI*1477*t))+between(t,0.9,1.2)*(sin(2*PI*697*t)+sin(2*PI*1633*t)))':s=8000:d=1.2" \
  -ac 1 -fflags +bitexact tone/dtmf_123A.wav

# Broken files
head -c 2000 type/sine_440hz_1s.mp3 > edge_case/truncated.mp3
head -c 20000 type/sine_440hz_1s.wav > edge_case/truncated_data_shorter_than_header.wav
python3 - <<'PY'
import struct
data = open('tone/sine_440hz_1s.wav', 'rb').read()
streaming = bytearray(data)
streaming[4:8] = b'\xff\xff\xff\xff'
index = streaming.index(b'data')
streaming[index + 4:index + 8] = b'\xff\xff\xff\xff'
open('edge_case/riff_and_data_size_0xffffffff_streaming.wav', 'wb').write(streaming)
header_only = data[:index + 4] + struct.pack('<I', 0)
open('edge_case/zero_samples_header_only.wav', 'wb').write(header_only)
PY
cp type/sine_440hz_1s.flac edge_case/flac_with_wav_extension.wav
