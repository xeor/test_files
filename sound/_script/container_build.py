#!/usr/bin/env python3
# Run: _script/container.sh sound [python3 _script/container_build.py <step> ...]
# speech    speech/: one sentence in English and Norwegian (espeak-ng): clean, with noise (10 dB SNR), 8 kHz G.711 telephone,
#           word by word with exact timings; two English speakers taking turns. Text and timings in speech/expected.json
# formats   type/: AMR-NB, AMR-WB, Speex, GSM (raw and WAV), Musepack, Opus in WebM, MIDI format 0 and 1 with SysEx, MusicXML
# loudness  tone/: EBU R128 reference (1 kHz, -23 LUFS); metadata/: ReplayGain tags in FLAC, MP3, Ogg Vorbis, Opus (R128 gain)
# gapless   edge_case/gapless/: one 4 s tone split into two parts as MP3, AAC and Opus; joined decode vs the source
# riff      metadata/: BWF with bext and iXML, WAV with cue points and labels (by hand)
# signal    tone/: 30 kHz at 96 kHz, 440 Hz with DC offset
# Each step runs on its own; failures are listed at the end and the exit code is 1.
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback
import wave
import xml.dom.minidom
from pathlib import Path

import mido
import numpy as np

sound = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp())
BITEXACT = ['-fflags', '+bitexact', '-flags:a', '+bitexact', '-map_metadata', '-1']


def run(*cmd, **kwargs):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, errors='replace', **kwargs)


def ffmpeg(*args):
    return run('ffmpeg', '-hide_banner', '-nostdin', '-loglevel', 'error', '-y', *args)


def probe(path, entries='stream=codec_name,sample_rate,channels:format=duration'):
    data = json.loads(run('ffprobe', '-v', 'error', '-show_entries', entries, '-of', 'json', path).stdout)
    stream = (data.get('streams') or [{}])[0]
    return {**stream, 'duration': round(float(data.get('format', {}).get('duration', 'nan')), 3)}


def merge_expected(path, update):
    expected = json.loads(path.read_text()) if path.exists() else {}
    for key, value in update.items():
        expected.setdefault(key, {}).update(value)
    path.write_text(json.dumps(expected, indent=1, ensure_ascii=False) + '\n')


def read_wav(path):
    with wave.open(str(path)) as w:
        assert w.getsampwidth() == 2, path
        data = np.frombuffer(w.readframes(w.getnframes()), '<i2').astype(np.float64) / 32768
        return data.reshape(-1, w.getnchannels()), w.getframerate()


def write_wav(path, samples, rate):
    samples = np.atleast_2d(samples.T).T if samples.ndim == 1 else samples
    pcm = np.round(np.clip(samples, -1, 32767 / 32768) * 32768).astype('<i2')
    with wave.open(str(path), 'wb') as w:
        w.setnchannels(pcm.shape[1])
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm.tobytes())


def sine(frequency, seconds, rate=48000, amplitude=0.5, channels=1):
    t = np.arange(round(seconds * rate)) / rate
    return np.repeat((amplitude * np.sin(2 * np.pi * frequency * t))[:, None], channels, axis=1)


# --- speech ---

RATE = 16000
SENTENCES = {
    'en': ('en-us', 'The quick brown fox jumps over the lazy dog, while the test files are transcribed.'),
    'no': ('nb', 'Den raske brune reven hopper over den late hunden, mens testfilene blir transkribert.'),
}
TURNS = [('A', 'en-us+m3', 'Good morning. Are the test files ready for transcription?'),
         ('B', 'en-us+f3', 'Yes, both the English and the Norwegian files are ready.'),
         ('A', 'en-us+m3', 'Thank you.')]


def speak(voice, text):
    raw = tmp / 'speak.wav'
    run('espeak-ng', '-v', voice, '-s', '150', '-w', raw, text)
    ffmpeg('-i', raw, '-ar', RATE, '-ac', 1, *BITEXACT, tmp / 'speak16k.wav')
    samples, _ = read_wav(tmp / 'speak16k.wav')
    voiced = np.flatnonzero(np.abs(samples[:, 0]) > 0.01)
    return samples[voiced[0]:voiced[-1] + 1, 0]


def silence(seconds):
    return np.zeros(round(seconds * RATE))


def seconds(samples):
    return round(len(samples) / RATE, 3)


def speech():
    out = sound / 'speech'
    out.mkdir(exist_ok=True)
    rng = np.random.default_rng(20130624)
    results = {}
    for language, (voice, text) in SENTENCES.items():
        lead = silence(0.5)
        clean = np.concatenate([lead, speak(voice, text), silence(0.5)])
        timing = {'text': text, 'language': language, 'voice': f'espeak-ng {voice}', 'speech start s': seconds(lead),
                  'speech end s': round(seconds(lead) + seconds(clean) - 1.0, 3)}
        write_wav(out / f'speech_{language}_clean_16khz.wav', clean, RATE)
        results[f'speech_{language}_clean_16khz.wav'] = timing
        speech_rms = np.sqrt(np.mean(clean[np.abs(clean) > 0.01] ** 2))
        noise = rng.standard_normal(len(clean)) * speech_rms / 10 ** (10 / 20)
        write_wav(out / f'speech_{language}_white_noise_snr_10db_16khz.wav', clean + noise, RATE)
        results[f'speech_{language}_white_noise_snr_10db_16khz.wav'] = {**timing, 'noise': 'white, SNR 10 dB against the voiced RMS, seed 20130624'}
        telephone = out / f'speech_{language}_telephone_8khz_mulaw.wav'
        ffmpeg('-i', out / f'speech_{language}_clean_16khz.wav', '-af', 'highpass=f=300,lowpass=f=3400', '-ar', 8000, '-c:a', 'pcm_mulaw',
               *BITEXACT, telephone)
        results[telephone.name] = {**timing, 'channel': '300-3400 Hz band-pass, 8 kHz, G.711 mu-law', **probe(telephone)}
        parts, words, position = [silence(0.5)], [], 0.5
        for word in text.rstrip('.').replace(',', '').split():
            spoken = speak(voice, word)
            words.append({'word': word, 'start': round(position, 3), 'end': round(position + seconds(spoken), 3)})
            parts += [spoken, silence(0.25)]
            position += seconds(spoken) + 0.25
        write_wav(out / f'speech_{language}_word_by_word_16khz.wav', np.concatenate(parts + [silence(0.25)]), RATE)
        results[f'speech_{language}_word_by_word_16khz.wav'] = {'text': text, 'language': language,
                                                               'how': 'each word synthesised alone, 250 ms gaps', 'words': words}
    parts, turns, position = [silence(0.5)], [], 0.5
    for speaker, voice, text in TURNS:
        spoken = speak(voice, text)
        turns.append({'speaker': speaker, 'voice': voice, 'text': text, 'start': round(position, 3), 'end': round(position + seconds(spoken), 3)})
        parts += [spoken, silence(0.6)]
        position += seconds(spoken) + 0.6
    write_wav(out / 'speech_en_two_speakers_turns_16khz.wav', np.concatenate(parts), RATE)
    results['speech_en_two_speakers_turns_16khz.wav'] = {'speakers': 2, 'turns': turns}
    merge_expected(out / 'expected.json', results)
    return {k: v.get('speech end s', v.get('turns', v.get('words', ''))) for k, v in results.items()}


# --- formats ---

def midi_files(out):
    sysex_gm_on = mido.Message('sysex', data=[0x7E, 0x7F, 0x09, 0x01])
    sysex_gs_reset = mido.Message('sysex', data=[0x41, 0x10, 0x42, 0x12, 0x40, 0x00, 0x7F, 0x00, 0x41])
    scale = [60, 62, 64, 65, 67, 69, 71, 72]

    def notes(channel, program, offset=0):
        events = [mido.Message('program_change', channel=channel, program=program, time=0)]
        for note in scale:
            events += [mido.Message('note_on', channel=channel, note=note + offset, velocity=90, time=0),
                       mido.Message('note_off', channel=channel, note=note + offset, velocity=0, time=480)]
        return events
    tempo = [mido.MetaMessage('track_name', name='test_files', time=0), mido.MetaMessage('set_tempo', tempo=500000, time=0),
             mido.MetaMessage('time_signature', numerator=4, denominator=4, time=0)]
    single = mido.MidiFile(type=0, ticks_per_beat=480)
    single.tracks.append(mido.MidiTrack(tempo + [sysex_gm_on, sysex_gs_reset] + notes(0, 0) + [mido.MetaMessage('end_of_track', time=0)]))
    single.save(out / 'c_major_scale_format0_sysex.mid')
    multi = mido.MidiFile(type=1, ticks_per_beat=480)
    multi.tracks.append(mido.MidiTrack(tempo + [sysex_gm_on, sysex_gs_reset, mido.MetaMessage('end_of_track', time=0)]))
    multi.tracks.append(mido.MidiTrack([mido.MetaMessage('track_name', name='piano', time=0)] + notes(0, 0) + [mido.MetaMessage('end_of_track', time=0)]))
    multi.tracks.append(mido.MidiTrack([mido.MetaMessage('track_name', name='strings a third up', time=0)] + notes(1, 48, 4)
                                       + [mido.MetaMessage('end_of_track', time=0)]))
    multi.save(out / 'c_major_scale_format1_3_tracks_sysex.mid')
    results = {}
    for name in ('c_major_scale_format0_sysex.mid', 'c_major_scale_format1_3_tracks_sysex.mid'):
        check = mido.MidiFile(out / name)
        results[name] = {'type': check.type, 'tracks': len(check.tracks), 'length s': round(check.length, 3),
                         'sysex': [m.hex() for track in check.tracks for m in track if m.type == 'sysex']}
    return results


def musicxml(out):
    steps = [('C', 4), ('D', 4), ('E', 4), ('F', 4), ('G', 4), ('A', 4), ('B', 4), ('C', 5)]
    measures = ''
    for number in (1, 2):
        attributes = ('<attributes><divisions>1</divisions><key><fifths>0</fifths></key><time><beats>4</beats><beat-type>4</beat-type></time>'
                      '<clef><sign>G</sign><line>2</line></clef></attributes>') if number == 1 else ''
        notes = ''.join(f'<note><pitch><step>{step}</step><octave>{octave}</octave></pitch><duration>1</duration><type>quarter</type></note>'
                        for step, octave in steps[(number - 1) * 4:number * 4])
        measures += f'<measure number="{number}">{attributes}{notes}</measure>'
    document = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE score-partwise PUBLIC "-//Recordare//DTD MusicXML 4.0 Partwise//EN" "http://www.musicxml.org/dtds/partwise.dtd">\n'
                '<score-partwise version="4.0"><work><work-title>C major scale (test_files)</work-title></work>'
                '<part-list><score-part id="P1"><part-name>Piano</part-name></score-part></part-list>'
                f'<part id="P1">{measures}</part></score-partwise>')
    pretty = xml.dom.minidom.parseString(document).toprettyxml(indent=' ', encoding='UTF-8').decode()
    (out / 'c_major_scale.musicxml').write_text(pretty)
    return {'c_major_scale.musicxml': {'notes': [f'{s}{o}' for s, o in steps], 'measures': 2, 'MusicXML': '4.0 partwise'}}


def formats():
    out = sound / 'type'
    write_wav(tmp / 'sine48k.wav', sine(440, 1), 48000)
    write_wav(tmp / 'sine16k.wav', sine(440, 1, 16000), 16000)
    write_wav(tmp / 'sine44k.wav', sine(440, 1, 44100, channels=2), 44100)
    for mode, rate, name in (('nb', 8000, 'sine_440hz_1s_amr_nb.amr'), ('wb', 16000, 'sine_440hz_1s_amr_wb.awb')):
        ffmpeg('-i', tmp / 'sine48k.wav', '-ar', rate, '-ac', 1, '-f', 's16le', tmp / f'{mode}.pcm')
        with open(tmp / f'{mode}.pcm', 'rb') as pcm, open(out / name, 'wb') as amr:
            subprocess.run(['amr_encode', mode], stdin=pcm, stdout=amr, check=True)
    run('speexenc', '--quality', '8', '--wideband', tmp / 'sine16k.wav', out / 'sine_440hz_1s_speex_wideband.spx')
    ffmpeg('-i', tmp / 'sine48k.wav', '-ar', 8000, '-c:a', 'libgsm', '-f', 'gsm', *BITEXACT, out / 'sine_440hz_1s.gsm')
    ffmpeg('-i', tmp / 'sine48k.wav', '-ar', 8000, '-c:a', 'libgsm_ms', *BITEXACT, out / 'sine_440hz_1s_gsm610.wav')
    run('mpcenc', '--standard', '--overwrite', tmp / 'sine44k.wav', out / 'sine_440hz_1s_musepack_sv8.mpc')
    ffmpeg('-i', tmp / 'sine48k.wav', '-c:a', 'libopus', '-b:a', '64k', *BITEXACT, out / 'sine_440hz_1s_opus.webm')
    results = {}
    for name in ('sine_440hz_1s_amr_nb.amr', 'sine_440hz_1s_amr_wb.awb', 'sine_440hz_1s_speex_wideband.spx', 'sine_440hz_1s.gsm',
                 'sine_440hz_1s_gsm610.wav', 'sine_440hz_1s_musepack_sv8.mpc', 'sine_440hz_1s_opus.webm'):
        results[name] = {'ffprobe': probe(out / name), 'file': run('file', '-b', out / name).stdout.strip()[:120]}
    results.update(midi_files(out))
    results.update(musicxml(out))
    merge_expected(out / 'expected.json', results)
    return results


# --- loudness ---

def ebur128(path):
    lines = run('ffmpeg', '-hide_banner', '-nostdin', '-i', path, '-af', 'ebur128=peak=true', '-f', 'null', '-').stderr.splitlines()
    summary = lines[next(i for i, line in enumerate(lines) if 'Summary:' in line):]
    values = {}
    for line in summary:
        key, _, value = line.strip().partition(':')
        if key in ('I', 'LRA', 'Peak') and value.strip():
            values.setdefault(key, value.strip())
    return values


def loudness():
    results = {}
    reference = sound / 'tone' / 'ebu_r128_reference_1khz_stereo_minus_23_lufs_10s.flac'
    write_wav(tmp / 'r128.wav', sine(1000, 10, amplitude=10 ** (-23 / 20), channels=2), 48000)
    ffmpeg('-i', tmp / 'r128.wav', *BITEXACT, reference)
    results[reference.name] = {'signal': '1 kHz sine, both channels at -23 dBFS peak, 10 s (EBU Tech 3341 case 1 uses 20 s)',
                               'expected integrated loudness': '-23.0 LUFS', 'ffmpeg ebur128': ebur128(reference)}
    merge_expected(sound / 'tone' / 'expected.json', results)

    loud = sine(1000, 5, amplitude=0.7, channels=2)
    write_wav(tmp / 'loud.wav', loud, 48000)
    measured = ebur128(tmp / 'loud.wav')
    integrated = float(measured['I'].split()[0])
    gain, peak = round(-18 - integrated, 2), round(float(np.abs(loud).max()), 6)
    r128_gain = round((-23 - integrated) * 256)
    tags = ['-metadata', f'REPLAYGAIN_TRACK_GAIN={gain:+.2f} dB', '-metadata', f'REPLAYGAIN_TRACK_PEAK={peak:.6f}',
            '-metadata', f'REPLAYGAIN_ALBUM_GAIN={gain:+.2f} dB', '-metadata', f'REPLAYGAIN_ALBUM_PEAK={peak:.6f}']
    metadata = sound / 'metadata'
    ffmpeg('-i', tmp / 'loud.wav', *BITEXACT, *tags, metadata / 'replaygain_tags.flac')
    ffmpeg('-i', tmp / 'loud.wav', '-c:a', 'libmp3lame', '-b:a', '128k', '-id3v2_version', '4', *BITEXACT, *tags, metadata / 'replaygain_tags_id3v2_txxx.mp3')
    ffmpeg('-i', tmp / 'loud.wav', '-c:a', 'libvorbis', '-q:a', '4', *BITEXACT, *tags, metadata / 'replaygain_tags.ogg')
    ffmpeg('-i', tmp / 'loud.wav', '-c:a', 'libopus', '-b:a', '96k', *BITEXACT, '-metadata', f'R128_TRACK_GAIN={r128_gain}', metadata / 'r128_track_gain.opus')
    results = {}
    for name in ('replaygain_tags.flac', 'replaygain_tags_id3v2_txxx.mp3', 'replaygain_tags.ogg', 'r128_track_gain.opus'):
        found = json.loads(run('ffprobe', '-v', 'error', '-show_entries', 'format_tags:stream_tags', '-of', 'json', metadata / name).stdout)
        tags_found = {**found.get('format', {}).get('tags', {}), **next(iter(found.get('streams', [])), {}).get('tags', {})}
        results[name] = {'signal': '1 kHz stereo sine, amplitude 0.7, 5 s', 'ffmpeg ebur128': measured,
                         'tags read by ffprobe': {k: v for k, v in tags_found.items() if 'GAIN' in k.upper() or 'PEAK' in k.upper()},
                         'ReplayGain 2 reference': '-18 LUFS', 'R128_TRACK_GAIN': 'Q7.8 dB relative to -23 LUFS' if name.endswith('.opus') else None}
    merge_expected(metadata / 'expected.json', results)
    return {'reference': ebur128(reference), 'replaygain': gain, 'r128': r128_gain}


# --- gapless ---

def gapless():
    out = sound / 'edge_case' / 'gapless'
    out.mkdir(parents=True, exist_ok=True)
    rate = 48000
    t = np.arange(4 * rate) / rate
    source = 0.5 * np.sin(2 * np.pi * (220 * t + 55 * t ** 2))[:, None]  # rising chirp: a gap or overlap is audible and measurable
    write_wav(out / 'chirp_4s_source.wav', source, rate)
    write_wav(tmp / 'part1.wav', source[:2 * rate], rate)
    write_wav(tmp / 'part2.wav', source[2 * rate:], rate)
    version = run('ffmpeg', '-version').stdout.split()[2]
    results = {'chirp_4s_source.wav': {'signal': 'chirp 220 Hz rising 110 Hz/s, 4 s, 48 kHz; parts split at exactly 2.000 s (sample 96000)'}}
    for codec, extension, args in (('mp3', 'mp3', ['-c:a', 'libmp3lame', '-b:a', '192k']), ('aac', 'm4a', ['-c:a', 'aac', '-b:a', '192k']),
                                   ('opus', 'opus', ['-c:a', 'libopus', '-b:a', '128k'])):
        decoded = []
        for part in ('part1', 'part2'):
            path = out / f'chirp_{part}_of_2.{extension}'
            ffmpeg('-i', tmp / f'{part}.wav', *args, *BITEXACT, path)
            ffmpeg('-i', path, '-ar', rate, '-ac', 1, *BITEXACT, tmp / f'{part}_{codec}.wav')
            decoded.append(read_wav(tmp / f'{part}_{codec}.wav')[0][:, 0])
        joined = np.concatenate(decoded)
        boundary = slice(2 * rate - 480, 2 * rate + 480)
        results[f'chirp_part1_of_2.{extension}'] = results[f'chirp_part2_of_2.{extension}'] = {
            'codec': codec, 'trim info': {'mp3': 'LAME tag encoder delay/padding', 'aac': 'MP4 elst: media_time 1024, duration 2.000 s',
                                          'opus': 'OpusHead pre-skip, end granule position'}[codec],
            f'ffmpeg {version}: decoded samples part 1, part 2 (source: 96000 each)': [len(d) for d in decoded],
            f'ffmpeg {version}: joined decode, max abs error within 10 ms of the split': round(float(np.abs(joined[boundary] - source[boundary, 0]).max()), 4)
            if len(joined) >= boundary.stop else 'joined decode shorter than the boundary window'}
    merge_expected(out / 'expected.json', results)
    return results


# --- RIFF chunks ---

def riff_chunk(kind, data):
    return kind + struct.pack('<I', len(data)) + data + b'\0' * (len(data) % 2)


def wav_with_chunks(samples, rate, before_data=(), after_data=()):
    pcm = np.round(np.clip(samples, -1, 32767 / 32768) * 32768).astype('<i2')
    fmt = struct.pack('<HHIIHH', 1, pcm.shape[1], rate, rate * 2 * pcm.shape[1], 2 * pcm.shape[1], 16)
    body = (b'WAVE' + riff_chunk(b'fmt ', fmt) + b''.join(riff_chunk(k, d) for k, d in before_data) + riff_chunk(b'data', pcm.tobytes())
            + b''.join(riff_chunk(k, d) for k, d in after_data))
    return b'RIFF' + struct.pack('<I', len(body)) + body


def riff():
    metadata = sound / 'metadata'
    rate = 48000
    samples = sine(440, 2)
    time_reference = 10 * 3600 * rate  # 10:00:00:00 at 48 kHz
    bext = (b'test_files BWF description'.ljust(256, b'\0') + b'test_files'.ljust(32, b'\0') + b'TF-BWF-0001'.ljust(32, b'\0')
            + b'2013-06-24' + b'12:00:00' + struct.pack('<QH', time_reference, 2) + b'\0' * 64
            + struct.pack('<hhhhh', -2300, 500, -100, -2000, -2200) + b'\0' * 180 + b'A=PCM,F=48000,W=16,M=mono,T=test_files\r\n')
    ixml = ('<?xml version="1.0" encoding="UTF-8"?>\n<BWFXML><IXML_VERSION>2.10</IXML_VERSION><PROJECT>test_files</PROJECT>'
            '<SCENE>1A</SCENE><TAKE>3</TAKE><TAPE>TF001</TAPE><NOTE>fictional production sound report</NOTE>'
            '<SPEED><TIMECODE_RATE>25/1</TIMECODE_RATE><TIMECODE_FLAG>NDF</TIMECODE_FLAG></SPEED>'
            '<TRACK_LIST><TRACK_COUNT>1</TRACK_COUNT><TRACK><CHANNEL_INDEX>1</CHANNEL_INDEX><NAME>Boom</NAME></TRACK></TRACK_LIST></BWFXML>\n').encode()
    (metadata / 'bwf_bext_ixml_timecode_10h.wav').write_bytes(wav_with_chunks(samples, rate, before_data=[(b'bext', bext)], after_data=[(b'iXML', ixml)]))
    cues = [(1, 0, 'start'), (2, rate // 2, 'half a second'), (3, rate + rate // 2, 'one and a half')]
    cue = struct.pack('<I', len(cues)) + b''.join(struct.pack('<II4sIII', ident, offset, b'data', 0, 0, offset) for ident, offset, _ in cues)
    labels = b'adtl' + b''.join(riff_chunk(b'labl', struct.pack('<I', ident) + text.encode() + b'\0') for ident, _, text in cues)
    (metadata / 'wav_cue_points_3_labels.wav').write_bytes(wav_with_chunks(samples, rate, after_data=[(b'cue ', cue), (b'LIST', labels)]))
    results = {}
    for name in ('bwf_bext_ixml_timecode_10h.wav', 'wav_cue_points_3_labels.wav'):
        found = json.loads(run('ffprobe', '-v', 'error', '-show_entries', 'format_tags:format=duration', '-of', 'json', metadata / name).stdout)
        results[name] = {'ffprobe tags': found['format'].get('tags', {}), 'duration': found['format'].get('duration')}
    results['bwf_bext_ixml_timecode_10h.wav'].update({'bext': {'TimeReference': time_reference, 'timecode': '10:00:00:00', 'version': 2,
                                                             'LoudnessValue': -23.0}, 'iXML': 'project test_files, scene 1A, take 3'})
    results['wav_cue_points_3_labels.wav']['cue points (sample, label)'] = [[offset, text] for _, offset, text in cues]
    merge_expected(metadata / 'expected.json', results)
    return results


# --- signal edge cases ---

def signal():
    tone = sound / 'tone'
    write_wav(tone / 'ultrasonic_30khz_at_96khz_1s.wav', sine(30000, 1, 96000), 96000)
    write_wav(tone / 'dc_offset_plus_0.25_sine_440hz_1s.wav', sine(440, 1, amplitude=0.5) + 0.25, 48000)
    results = {'ultrasonic_30khz_at_96khz_1s.wav': {'signal': '30 kHz sine, amplitude 0.5, 96 kHz; inaudible, aliases to 18 kHz if resampled to 48 kHz without filtering'},
               'dc_offset_plus_0.25_sine_440hz_1s.wav': {'signal': '440 Hz sine amplitude 0.5 plus DC 0.25 (peak 0.75, trough -0.25)'}}
    for name in results:
        stats = run('ffmpeg', '-hide_banner', '-nostdin', '-i', tone / name, '-af', 'astats=measure_overall=DC_offset+Peak_level', '-f', 'null', '-').stderr
        results[name]['ffmpeg astats'] = [line.split('] ')[-1].strip() for line in stats.splitlines() if 'DC offset' in line or 'Peak level' in line][-2:]
    merge_expected(tone / 'expected.json', results)
    return results


STEPS = {'speech': speech, 'formats': formats, 'loudness': loudness, 'gapless': gapless, 'riff': riff, 'signal': signal}

if __name__ == '__main__':
    failed = []
    for name in sys.argv[1:] or STEPS:
        print(f'== {name}', flush=True)
        try:
            print(json.dumps(STEPS[name](), indent=1, ensure_ascii=False, default=str)[:2500], flush=True)
        except subprocess.CalledProcessError as error:
            failed.append(name)
            print(f'FAILED {name}: exit {error.returncode}: {error.cmd}\n{(error.stderr or "")[-2000:]}', flush=True)
        except (AssertionError, FileNotFoundError, KeyError, StopIteration, ValueError) as error:
            failed.append(name)
            print(f'FAILED {name}: {type(error).__name__}: {error}\n{traceback.format_exc()[-1500:]}', flush=True)
    shutil.rmtree(tmp)
    if failed:
        print('failed steps:', ' '.join(failed))
        sys.exit(1)
