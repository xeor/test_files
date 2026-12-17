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
video testsrc_320x240_2s_prores_pcm.mov prores_ks pcm_s16le -profile:v 3 -pix_fmt yuv422p10le
video testsrc_320x240_2s_mpeg2_mp2.mpg mpeg2video mp2
video testsrc_320x240_2s_mpeg1_mp2.mpg mpeg1video mp2 -f mpeg
video testsrc_320x240_2s_h264_aac.ts libx264 aac
video testsrc_320x240_2s_flv1_mp3.flv flv libmp3lame
video testsrc_320x240_2s_mjpeg_pcm.avi mjpeg pcm_s16le -pix_fmt yuvj420p
video testsrc_320x240_2s_wmv2_wma.wmv wmv2 wmav2
video testsrc_320x240_2s_theora_vorbis.ogv libtheora libvorbis
video testsrc_320x240_2s_ffv1_flac.mkv ffv1 flac
video testsrc_352x288_2s_h263_aac.3gp h263 aac -s 352x288
"$FFMPEG" -hide_banner -loglevel error -y -f lavfi -i 'testsrc2=size=720x576:rate=25:duration=0.2' -f lavfi -i 'sine=frequency=440:duration=0.2:sample_rate=48000' \
  -c:v dvvideo -pix_fmt yuv420p -c:a pcm_s16le -ac 2 -fflags +bitexact -map_metadata -1 type/testsrc_720x576_0.2s_dv_pcm.dv

# Containers and variants
mkdir -p edge_case subtitle streaming
video ../edge_case/moov_atom_at_end_not_faststart.mp4 libx264 aac
video ../edge_case/fragmented_fmp4.mp4 libx264 aac -movflags frag_keyframe+empty_moov+default_base_moof
"$FFMPEG" -hide_banner -loglevel error -y -display_rotation 90 -i type/testsrc_320x240_2s_h264_aac.mp4 -c copy edge_case/rotation_90_display_matrix.mp4
video ../edge_case/hevc_10bit_hdr10_bt2020_pq.mp4 libx265 aac -tag:v hvc1 -pix_fmt yuv420p10le -color_primaries bt2020 -color_trc smpte2084 -colorspace bt2020nc \
  -x265-params 'log-level=error:colorprim=bt2020:transfer=smpte2084:colormatrix=bt2020nc:hdr10=1:master-display=G(13250,34500)B(7500,3000)R(34000,16000)WP(15635,16450)L(10000000,1):max-cll=1000,400'
video ../edge_case/vp9_alpha_channel.webm libvpx-vp9 libopus -pix_fmt yuva420p -vf 'format=yuva420p,colorchannelmixer=aa=0.5'
video ../edge_case/h264_interlaced.mkv libx264 aac -flags +ildct+ilme -x264opts tff=1
video ../edge_case/h264_odd_dimensions_321x241_yuv444.mp4 libx264 aac -vf scale=321:241 -pix_fmt yuv444p
video ../edge_case/h264_60fps.mp4 libx264 aac -r 60
video ../edge_case/video_only_no_audio.mp4 libx264 aac -an
"$FFMPEG" -hide_banner -loglevel error -y -f lavfi -i 'sine=frequency=440:duration=2:sample_rate=48000' -c:a aac -fflags +bitexact edge_case/audio_only.mp4
"$FFMPEG" -hide_banner -loglevel error -y -f lavfi -i 'testsrc2=size=320x240:rate=25:duration=0.04' -c:v libx264 -pix_fmt yuv420p -fflags +bitexact edge_case/single_frame.mp4
# Variable frame rate: frames at irregular timestamps
"$FFMPEG" -hide_banner -loglevel error -y -f lavfi -i 'testsrc2=size=320x240:rate=25:duration=2' \
  -vf "setpts='if(lt(N,25),N/25,(25+(N-25)*3)/25)/TB'" -fps_mode vfr -c:v libx264 -pix_fmt yuv420p -fflags +bitexact edge_case/variable_frame_rate.mkv
# Two audio tracks with languages
"$FFMPEG" -hide_banner -loglevel error -y -f lavfi -i 'testsrc2=size=320x240:rate=25:duration=2' \
  -f lavfi -i 'sine=frequency=440:duration=2' -f lavfi -i 'sine=frequency=880:duration=2' \
  -map 0 -map 1 -map 2 -c:v libx264 -pix_fmt yuv420p -c:a aac -metadata:s:a:0 language=eng -metadata:s:a:1 language=nor -fflags +bitexact edge_case/two_audio_tracks_eng_nor.mkv
head -c 30000 type/testsrc_320x240_2s_h264_aac.mp4 > edge_case/truncated.mp4

# Subtitles
cat > subtitle/testsrc.srt <<'SRT'
1
00:00:00,000 --> 00:00:01,000
Lorem ipsum, <i>dolor</i> sit amet

2
00:00:01,000 --> 00:00:02,000
Blåbærsyltetøy, 日本語, 🦀
SRT
cat > subtitle/testsrc.vtt <<'VTT'
WEBVTT

00:00:00.000 --> 00:00:01.000 position:10% align:start
Lorem ipsum, <i>dolor</i> sit amet

NOTE comment block

00:00:01.000 --> 00:00:02.000
<v Jane>Blåbærsyltetøy, 日本語, 🦀
VTT
"$FFMPEG" -hide_banner -loglevel error -y -i subtitle/testsrc.srt subtitle/testsrc.ass
cat > subtitle/testsrc.ttml <<'TTML'
<?xml version="1.0" encoding="UTF-8"?>
<tt xmlns="http://www.w3.org/ns/ttml" xml:lang="en">
  <body>
    <div>
      <p begin="00:00:00.000" end="00:00:01.000">Lorem ipsum, dolor sit amet</p>
      <p begin="00:00:01.000" end="00:00:02.000">Blåbærsyltetøy, 日本語, 🦀</p>
    </div>
  </body>
</tt>
TTML
cat > subtitle/testsrc.sbv <<'SBV'
0:00:00.000,0:00:01.000
Lorem ipsum, dolor sit amet

0:00:01.000,0:00:02.000
Blåbærsyltetøy, 日本語, 🦀
SBV
"$FFMPEG" -hide_banner -loglevel error -y -i type/testsrc_320x240_2s_h264_aac.mp4 -i subtitle/testsrc.srt -i subtitle/testsrc.ass \
  -map 0 -map 1 -map 2 -c copy -c:s:0 srt -c:s:1 ass -metadata:s:s:0 language=eng -metadata:s:s:1 language=eng -fflags +bitexact subtitle/embedded_srt_and_ass.mkv
"$FFMPEG" -hide_banner -loglevel error -y -i type/testsrc_320x240_2s_h264_aac.mp4 -i subtitle/testsrc.srt \
  -map 0 -map 1 -c copy -c:s mov_text -fflags +bitexact subtitle/embedded_mov_text.mp4
"$FFMPEG" -hide_banner -loglevel error -y -i type/testsrc_320x240_2s_h264_aac.mp4 -vf "subtitles=subtitle/testsrc.srt:force_style='FontName=Helvetica'" -c:a copy -fflags +bitexact subtitle/burned_in.mp4

# Streaming: HLS and DASH, 1 s segments
rm -rf streaming/hls streaming/dash
mkdir -p streaming/hls streaming/dash
source=streaming/source_keyframe_every_1s.mp4
video ../streaming/source_keyframe_every_1s.mp4 libx264 aac -g 25 -keyint_min 25 -sc_threshold 0
"$FFMPEG" -hide_banner -loglevel error -y -i "$source" -c copy -f hls -hls_time 1 -hls_playlist_type vod \
  -hls_segment_filename streaming/hls/segment_%03d.ts streaming/hls/index.m3u8
"$FFMPEG" -hide_banner -loglevel error -y -i "$source" -c copy -f dash -seg_duration 1 -use_template 1 -use_timeline 0 \
  streaming/dash/manifest.mpd
rm -f "$source"
