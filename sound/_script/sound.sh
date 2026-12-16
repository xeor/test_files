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
