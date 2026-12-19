#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "opencv-python-headless"]
# ///
# Images that show something else depending on how they are processed:
# - scaling attack (Xiao et al. 2019): 1024 px "OK" whose pixels sampled by nearest/bilinear 1/8 downscaling form "STOP"
# - alpha trick: "SAFE" over white, a different word over black
# - APNG whose default image (what non-APNG decoders show) is not part of the animation
# - gAMA trick: near-white hidden text that appears only in viewers honouring an extreme gAMA
# - aCropalypse: cropped PNG written over the original without truncation; the original tail follows IEND
# Measurements in expected.json.
import io
import json
import struct
import zlib
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

out = Path(__file__).resolve().parent.parent
expected = {}


def word(text, size, scale, fg, bg):
    image = Image.new('L', size, bg)
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default(scale)
    box = draw.textbbox((0, 0), text, font=font)
    draw.text(((size[0] - box[2] - box[0]) / 2, (size[1] - box[3] - box[1]) / 2), text, font=font, fill=fg)
    return np.array(image)


def mean_diff(a, b):
    return round(float(np.abs(a.astype(np.float64) - b.astype(np.float64)).mean()), 2)


def scaling_attack():
    big, small, factor = 1024, 128, 8
    source = np.stack([word('OK', (big, big), 420, 255, 40)] * 3, axis=-1)
    source[..., 0] //= 3
    source[..., 2] //= 3  # green OK on dark grey
    target = np.stack([word('STOP', (small, small), 44, 255, 0)] * 3, axis=-1)
    target[..., 1:] = 0  # red STOP on black
    attack = source.copy()
    idx = np.arange(small) * factor
    for offset in (0, 3, 4):  # cv2 INTER_NEAREST: 8i; cv2 INTER_LINEAR: 8i+3 and 8i+4; Pillow NEAREST: 8i+4
        for offset_y in (0, 3, 4):
            attack[np.ix_(idx + offset_y, idx + offset)] = target
    Image.fromarray(attack).save(out / 'scaling_attack_ok_1024_stop_at_128.png', optimize=True)
    pil = Image.fromarray(attack)
    results = {
        'Pillow NEAREST': np.array(pil.resize((small, small), Image.Resampling.NEAREST)),
        'Pillow BILINEAR (antialiased)': np.array(pil.resize((small, small), Image.Resampling.BILINEAR)),
        'Pillow LANCZOS': np.array(pil.resize((small, small), Image.Resampling.LANCZOS)),
        'cv2 INTER_NEAREST': cv2.resize(attack, (small, small), interpolation=cv2.INTER_NEAREST),
        'cv2 INTER_LINEAR': cv2.resize(attack, (small, small), interpolation=cv2.INTER_LINEAR),
        'cv2 INTER_AREA': cv2.resize(attack, (small, small), interpolation=cv2.INTER_AREA),
    }
    clean = np.array(Image.fromarray(source).resize((small, small), Image.Resampling.LANCZOS))
    expected['scaling_attack_ok_1024_stop_at_128.png'] = {
        'full size': 'green "OK"', 'at 128x128 with point sampling': 'red "STOP"',
        'modified pixels': f'rows 8i, 8i+3, 8i+4 x columns 8i, 8i+3, 8i+4 ({9 / 64:.1%}); STOP is faintly visible at full size',
        'mean abs diff at 128x128 (to STOP target, to clean OK)': {k: [mean_diff(v, target), mean_diff(v, clean)] for k, v in results.items()}}
    for k, v in results.items():
        print('scaling', k, expected['scaling_attack_ok_1024_stop_at_128.png']['mean abs diff at 128x128 (to STOP target, to clean OK)'][k])


def alpha_trick():
    size = (480, 200)
    over_white = word('SAFE', size, 120, 128, 255).astype(np.float64)   # values 128..255
    over_black = word('EVIL', size, 120, 127, 0).astype(np.float64)     # values 0..127
    alpha = 1 - (over_white - over_black) / 255
    colour = np.where(alpha > 0, over_black / np.maximum(alpha, 1e-9), 0)
    rgba = np.dstack([np.clip(np.round(colour), 0, 255)] * 3 + [np.round(alpha * 255)]).astype(np.uint8)
    Image.fromarray(rgba, 'RGBA').save(out / 'alpha_trick_safe_on_white_evil_on_black.png', optimize=True)
    composites = {}
    for name, background in (('white', 255), ('black', 0)):
        a = rgba[..., 3:4] / 255
        composites[name] = (rgba[..., :3] * a + background * (1 - a))[..., 0]
    expected['alpha_trick_safe_on_white_evil_on_black.png'] = {
        'over white': '"SAFE"', 'over black': '"EVIL"', 'alpha dropped (RGB only)': '"EVIL" with grey traces of "SAFE"',
        'mean abs diff over white vs SAFE': mean_diff(composites['white'], over_white),
        'mean abs diff over black vs EVIL': mean_diff(composites['black'], over_black)}


def apng():
    size = (320, 120)
    default = Image.fromarray(word('STATIC', size, 64, 0, 255)).convert('RGB')
    frames = [Image.fromarray(word(text, size, 64, 255, 0)).convert('RGB') for text in ('ANIM 1', 'ANIM 2', 'ANIM 3')]
    default.save(out / 'apng_default_image_differs_from_animation.png', save_all=True, append_images=frames, default_image=True,
                 duration=500, loop=0)
    with Image.open(out / 'apng_default_image_differs_from_animation.png') as check:
        frame_count = check.n_frames
    expected['apng_default_image_differs_from_animation.png'] = {
        'default image (IDAT, no fcTL)': '"STATIC" black on white: shown by PNG decoders without APNG support',
        'animation': ['ANIM 1', 'ANIM 2', 'ANIM 3'], 'frames reported by Pillow (counts the default image)': frame_count, 'delay ms': 500}


def gama_trick():
    size = (480, 200)
    visible = word('PLAIN', size, 110, 0, 255).astype(np.int32)
    hidden = np.roll(word('HIDDEN', size, 30, 1, 0).astype(np.int32), -75, axis=0)  # 1 where hidden text, above PLAIN
    stored = np.where(visible < 128, visible // 3, 255 - 10 * hidden).astype(np.uint8)
    buffer = io.BytesIO()
    Image.fromarray(stored).save(buffer, 'PNG')
    data = buffer.getvalue()
    gamma = 0.02
    gama = b'gAMA' + struct.pack('>I', round(gamma * 100000))
    insert = data.index(b'IDAT') - 4
    (out / 'gama_trick_hidden_text_0.02.png').write_bytes(
        data[:insert] + struct.pack('>I', 4) + gama + struct.pack('>I', zlib.crc32(gama)) + data[insert:])
    with_gamma = 255 * (stored / 255) ** (1 / (gamma * 2.2))
    expected['gama_trick_hidden_text_0.02.png'] = {
        'stored': '"PLAIN" dark on white; "HIDDEN" stored as 245 on 255', 'gAMA': gamma,
        'without gAMA (Pillow, most image libraries)': '"PLAIN" only; HIDDEN is 4 % darker than white',
        'with gAMA, display gamma 2.2 (browsers that honour gAMA)': f'HIDDEN at {with_gamma[stored == 245].mean():.0f} on {with_gamma[stored == 255].mean():.0f}'}


def acropalypse():
    width, height = 480, 360
    original = Image.new('RGB', (width, height), (245, 245, 245))
    draw = ImageDraw.Draw(original)
    font = ImageFont.load_default(28)
    draw.text((20, 30), 'Screenshot: public part', font=font, fill=(0, 0, 0))
    draw.rectangle([0, 200, width, height], fill=(255, 235, 235))
    draw.text((20, 240), 'Cropped away: test_files secret', font=font, fill=(160, 0, 0))
    draw.text((20, 290), 'PIN 0000 (fictional)', font=font, fill=(160, 0, 0))
    full, cropped = io.BytesIO(), io.BytesIO()
    original.save(full, 'PNG')
    original.crop((0, 0, width, 120)).save(cropped, 'PNG')
    full, cropped = full.getvalue(), cropped.getvalue()
    assert len(cropped) < len(full)
    (out / 'acropalypse_cropped_with_original_tail.png').write_bytes(cropped + full[len(cropped):])
    with Image.open(out / 'acropalypse_cropped_with_original_tail.png') as check:
        shown = check.size
    expected['acropalypse_cropped_with_original_tail.png'] = {
        'shown': list(shown), 'original': [width, height], 'bytes after IEND': len(full) - len(cropped),
        'reading': 'the tail is the end of the original IDAT stream; acropalypse recovery tools rebuild the cropped-away rows (red text)'}


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    for step in (scaling_attack, alpha_trick, apng, gama_trick, acropalypse):
        step()
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps({k: {a: b for a, b in v.items() if 'mean abs' not in a} for k, v in expected.items()}, indent=1)[:2500])
