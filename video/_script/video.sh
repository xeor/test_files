#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p type
# Static ffmpeg from imageio-ffmpeg (has x264, x265, vpx, aom, opus)
FFMPEG=${FFMPEG:-$(uv run --quiet --with imageio-ffmpeg python -c 'import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())')}

video() { # output video-codec audio-codec [args]
  o=$1 v=$2 a=$3; shift 3
  "$FFMPEG" -hide_banner -loglevel error -y \
    -f lavfi -i 'testsrc2=size=320x240:rate=25:duration=2' \
    -f lavfi -i 'sine=frequency=440:duration=2:sample_rate=48000' \
    -c:v "$v" -pix_fmt yuv420p -c:a "$a" -ac 1 -shortest -fflags +bitexact -map_metadata -1 "$@" "type/$o"
}

video testsrc_320x240_2s_h264_aac.mp4 libx264 aac -movflags +faststart
video testsrc_320x240_2s_hevc_aac.mp4 libx265 aac -tag:v hvc1 -x265-params log-level=error
video testsrc_320x240_2s_av1_opus.mp4 libaom-av1 libopus -cpu-used 8
video testsrc_320x240_2s_vp9_opus.webm libvpx-vp9 libopus
video testsrc_320x240_2s_vp8_vorbis.webm libvpx libvorbis
video testsrc_320x240_2s_h264_aac.mkv libx264 aac
video testsrc_320x240_2s_h264_aac.mov libx264 aac
