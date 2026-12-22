#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow>=10.1", "numpy", "colour-science"]
# ///
# Colour vision material with a known answer (original designs, not Ishihara copies). Not a diagnostic test:
# uncalibrated screens, no clinical validation. A missed plate is a reason to see an optometrist, nothing more.
# - dot plates named after the figure and who misses it: figure and ground differ in one cone only (L: protan,
#   M: deutan, S: tritan), so an observer without that cone gets no signal; random lightness per dot hides
#   leftover brightness cues; high and low contrast for red-green; a lightness-only plate everyone reads
# - each plate as a dichromat sees it (Brettel 1997) and as luminance only
# - palettes that collapse under CVD (status colours, diverging map legend), Machado 2009 at 100 % and 50 %
# - cone-contrast patches (L, M, S isolating) on grey
# expected.json: reading per observer, cone contrasts and the figure/ground colour difference per model.
import json
import warnings
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

warnings.filterwarnings('ignore', module='colour')
import colour  # noqa: E402

out = Path(__file__).resolve().parent.parent
rng = np.random.default_rng(2013)
SIZE, RADIUS = 800, 380
DOT_PASSES = [(13, 1500), (10, 4000), (7.5, 10000), (5.5, 25000), (4, 50000)]  # radius px, attempts
DOT_GAP = 1.5
GAP_COLOUR = (236, 236, 236)
LIGHTNESS_NOISE = (0.7, 1.2)
RED_GREEN_BASE = (0.40, 0.30, 0.15)  # linear sRGB
BLUE_YELLOW_BASE = (0.42, 0.42, 0.30)
SRGB_TO_XYZ = np.array([[0.4124, 0.3576, 0.1805], [0.2126, 0.7152, 0.0722], [0.0193, 0.1192, 0.9505]])
XYZ_TO_LMS = np.array([[0.4002, 0.7076, -0.0808], [-0.2263, 1.1653, 0.0457], [0.0, 0.0, 0.9182]])  # Hunt-Pointer-Estevez
RGB_TO_LMS = XYZ_TO_LMS @ SRGB_TO_XYZ
MACHADO = {'protanopia': ('Protanomaly', 1.0), 'deuteranopia': ('Deuteranomaly', 1.0), 'tritanomaly (Machado, full shift)': ('Tritanomaly', 1.0),
           'protanomaly 50 %': ('Protanomaly', 0.5), 'deuteranomaly 50 %': ('Deuteranomaly', 0.5), 'tritanomaly 50 %': ('Tritanomaly', 0.5)}
expected = {'model': f'colour-science {colour.__version__}; cones: Hunt-Pointer-Estevez on CIE 1931 XYZ of sRGB; plates: Brettel 1997 dichromats; '
                     'palettes: Machado 2009 on linear sRGB; achromatopsia / luminance only = Rec. 709 luminance',
            'not a diagnostic test': 'Screens are not calibrated and the plates are not clinically validated. Normal colour vision reads every plate_*.png '
                                     'without a "__" suffix. A missed plate is a reason for a proper examination, not a diagnosis; a read plate does not '
                                     'rule out a mild deficiency.'}


def to_linear(srgb8):
    return colour.cctf_decoding(np.asarray(srgb8, dtype=np.float64) / 255)


def to_srgb8(linear):
    return np.clip(np.round(colour.cctf_encoding(np.clip(linear, 0, 1)) * 255), 0, 255).astype(np.uint8)


def simulate(linear, name):
    if name == 'achromatopsia':
        y = linear @ SRGB_TO_XYZ[1]
        return np.repeat(y[..., None], 3, axis=-1)
    deficiency, severity = MACHADO[name]
    return np.clip(linear @ colour.blindness.matrix_cvd_Machado2009(deficiency, severity).T, 0, 1)


BRETTEL = {'protanopia': (0, (575, 475)), 'deuteranopia': (1, (575, 475)), 'tritanopia': (2, (660, 485))}


def simulate_dichromat(linear, name):
    """Brettel, Viénot, Mollon 1997: the missing cone is replaced from two half-planes through white and a spectral anchor."""
    cone, wavelengths = BRETTEL[name]
    i, j = (k for k in range(3) if k != cone)
    lms = linear @ RGB_TO_LMS.T
    white = RGB_TO_LMS @ np.ones(3)
    planes = [np.cross(white, XYZ_TO_LMS @ colour.wavelength_to_XYZ(w)) for w in wavelengths]
    first = lms[..., j] * white[i] < white[j] * lms[..., i]
    replaced = [-(plane[i] * lms[..., i] + plane[j] * lms[..., j]) / plane[cone] for plane in planes]
    lms = lms.copy()
    lms[..., cone] = np.where(first, *replaced)
    return np.clip(lms @ np.linalg.inv(RGB_TO_LMS).T, 0, 1)


def packed_dots():
    """Dart throwing in a disc, large radii first so the small dots fill the gaps; returns rows of (x, y, r)."""
    dots = np.empty((6000, 3))
    count = 0
    for radius, attempts in DOT_PASSES:
        for _ in range(attempts):
            r = radius * rng.uniform(0.85, 1.0)
            angle, dist = rng.uniform(0, 2 * np.pi), (RADIUS - r) * np.sqrt(rng.uniform())
            x, y = SIZE / 2 + dist * np.cos(angle), SIZE / 2 + dist * np.sin(angle)
            placed = dots[:count]
            if (np.hypot(placed[:, 0] - x, placed[:, 1] - y) < placed[:, 2] + r + DOT_GAP).any():
                continue
            dots[count] = x, y, r
            count += 1
    return dots[:count]


def figure_mask(figure):
    mask = Image.new('L', (SIZE, SIZE), 0)
    draw = ImageDraw.Draw(mask)
    if figure == 'path':
        points = [(150 + t, SIZE / 2 + 150 * np.sin(t / 80)) for t in range(0, 501, 4)]
        draw.line(points, fill=255, width=70, joint='curve')
        for x, y in (points[0], points[-1]):
            draw.ellipse([x - 35, y - 35, x + 35, y + 35], fill=255)
    else:
        font = ImageFont.load_default(size=520 if len(figure) == 1 else 380)
        draw.text((SIZE / 2, SIZE / 2), figure, fill=255, font=font, anchor='mm', stroke_width=5)
    return np.array(mask) > 0


def difference(linear_pair):
    a, b = (colour.XYZ_to_Lab(colour.sRGB_to_XYZ(colour.cctf_encoding(v))) for v in linear_pair)
    return round(float(colour.delta_E(a, b, method='CIE 2000')), 2)


def plate(name, figure, figure_linear, ground_linear, design, reading):
    dots, mask = packed_dots(), figure_mask(figure)
    canvas = Image.new('RGB', (SIZE, SIZE), GAP_COLOUR)
    draw = ImageDraw.Draw(canvas)
    inside = mask[dots[:, 1].astype(int), dots[:, 0].astype(int)]
    for (x, y, r), is_figure, k in zip(dots, inside, rng.uniform(*LIGHTNESS_NOISE, len(dots))):
        colour_linear = (figure_linear if is_figure else ground_linear) * k
        assert colour_linear.min() >= 0 and colour_linear.max() <= 1, (name, colour_linear)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=tuple(int(v) for v in to_srgb8(colour_linear)))
    canvas.save(out / f'plate_{name}.png', optimize=True)
    source = to_linear(np.array(canvas))
    pair = np.array([figure_linear, ground_linear])
    lms = pair @ RGB_TO_LMS.T
    luminance = pair @ SRGB_TO_XYZ[1]
    contrast = {'normal': difference(pair)}
    files = []
    for simulation in BRETTEL:
        files.append(f'plate_{name}__simulated_{simulation}.png')
        Image.fromarray(to_srgb8(simulate_dichromat(source, simulation))).save(out / files[-1], optimize=True)
        contrast[f'{simulation} (Brettel 1997)'] = difference(simulate_dichromat(pair, simulation))
    files.append(f'plate_{name}__luminance_only.png')
    Image.fromarray(to_srgb8(simulate(source, 'achromatopsia'))).save(out / files[-1], optimize=True)
    for simulation in MACHADO:
        contrast[f'{simulation.split(" (")[0]} (Machado 2009)'] = difference(simulate(pair, simulation))
    expected[f'plate_{name}.png'] = {
        'figure': figure, 'design': design, 'reading': reading, 'dots': len(dots), 'figure dots': int(inside.sum()),
        'figure, ground sRGB at mean lightness': [[int(v) for v in to_srgb8(c)] for c in pair],
        'Michelson contrast figure vs ground': {**{cone: round(float((a - b) / (a + b)), 4) for cone, (a, b) in zip('LMS', lms.T)},
                                                'luminance (Rec. 709)': round(float(np.subtract(*luminance) / luminance.sum()), 4)},
        'lightness noise per dot (linear scale)': list(LIGHTNESS_NOISE),
        'figure vs ground at mean lightness, CIEDE2000': contrast, 'derived files': files}
    print(name, len(dots), int(inside.sum()), expected[f'plate_{name}.png']['Michelson contrast figure vs ground'], contrast)


def cone_pair(base, cone, contrast):
    """Two colours around base that differ only in one cone, with that Michelson contrast: invisible without that cone."""
    base = np.array(base)
    delta = np.linalg.inv(RGB_TO_LMS) @ (np.eye(3)[cone] * (RGB_TO_LMS @ base) * contrast)
    return base + delta, base - delta


PLATES = [  # name, figure, base (linear sRGB), cone, contrast, who misses it
    ('5_missed_by_protan', '5', RED_GREEN_BASE, 0, 0.20, 'protan'),
    ('29_missed_by_protan_low_contrast', '29', RED_GREEN_BASE, 0, 0.06, 'protan'),
    ('6_missed_by_deutan', '6', RED_GREEN_BASE, 1, -0.20, 'deutan'),
    ('37_missed_by_deutan_low_contrast', '37', RED_GREEN_BASE, 1, -0.06, 'deutan'),
    ('path_missed_by_tritan', 'path', BLUE_YELLOW_BASE, 2, 0.60, 'tritan'),
]
OTHER_RED_GREEN = {'protan': 'deuteranopia', 'deutan': 'protanopia'}


def plates():
    grey = to_linear((150, 150, 150))
    plate('8_seen_by_everyone', '8', 0.45 * grey, grey, 'lightness only: the figure is darker, same chromaticity',
          {'everyone, including every colour vision deficiency': '8'})
    for name, figure, base, cone, contrast, observer in PLATES:
        low = 'low_contrast' in name
        reading = {'normal': figure, f'{observer}opia (dichromat)': 'nothing'}
        if observer in OTHER_RED_GREEN:
            reading[f'{OTHER_RED_GREEN[observer]} (dichromat)'] = 'probably nothing: too weak under the lightness noise' if low else f'{figure}, weak'
            reading[f'{observer}omaly (anomalous trichromat)'] = 'faint: missed with a strong anomaly, a mild case may read it' if low else 'usually read, weaker'
        plate(name, figure, *cone_pair(base, cone, contrast),
              f'{"LMS"[cone]}-cone isolating, Michelson contrast {abs(contrast)}: the figure and the ground excite the other two cones equally',
              reading)


PALETTES = {
    'status_red_green': {'ok': (46, 204, 113), 'warning': (241, 196, 15), 'error': (231, 76, 60)},
    'map_legend_red_yellow_green': {'1': (215, 48, 39), '2': (252, 141, 89), '3': (254, 224, 139), '4': (217, 239, 139), '5': (145, 207, 96), '6': (26, 152, 80)},
    'map_legend_colourblind_safe': {'1': (0, 114, 178), '2': (86, 180, 233), '3': (240, 228, 66), '4': (230, 159, 0), '5': (213, 94, 0), '6': (0, 0, 0)},
}


def palettes():
    for name, swatches in PALETTES.items():
        rows = ['normal', *MACHADO, 'achromatopsia']
        image = np.zeros((len(rows) * 60, len(swatches) * 120, 3), dtype=np.uint8)
        linear = to_linear(np.array(list(swatches.values())))
        report = {}
        for row, simulation in enumerate(rows):
            simulated = linear if simulation == 'normal' else simulate(linear, simulation)
            for column, value in enumerate(to_srgb8(simulated)):
                image[row * 60:(row + 1) * 60, column * 120:(column + 1) * 120] = value
            lab = colour.XYZ_to_Lab(colour.sRGB_to_XYZ(colour.cctf_encoding(simulated)))
            report[simulation] = round(float(min(colour.delta_E(lab[i], lab[j], method='CIE 2000')
                                                 for i in range(len(lab)) for j in range(i + 1, len(lab)))), 2)
        Image.fromarray(image).save(out / f'palette_{name}.png', optimize=True)
        expected[f'palette_{name}.png'] = {'swatches (columns)': {k: list(v) for k, v in swatches.items()}, 'rows': rows,
                                           'smallest pairwise CIEDE2000 per row': report}


def cone_contrast():
    grey = to_linear((128, 128, 128))
    grey_lms = RGB_TO_LMS @ grey
    contrasts = {'L': [0.01, 0.02, 0.05, 0.10, 0.15], 'M': [0.01, 0.02, 0.05, 0.10, 0.15], 'S': [0.05, 0.10, 0.20, 0.40, 0.60]}
    image = np.full((3 * 140 + 20, 5 * 140 + 20, 3), 128, dtype=np.uint8)
    for row, (cone, levels) in enumerate(contrasts.items()):
        for column, c in enumerate(levels):
            delta = np.linalg.inv(RGB_TO_LMS) @ (np.eye(3)['LMS'.index(cone)] * grey_lms * c)
            patch = grey + delta
            assert patch.min() >= 0 and patch.max() <= 1, (cone, c)
            top, left = 20 + row * 140, 20 + column * 140
            image[top:top + 120, left:left + 120] = to_srgb8(patch)
    Image.fromarray(image).save(out / 'cone_contrast_patches_720x440.png', optimize=True)
    expected['cone_contrast_patches_720x440.png'] = {'background': 128, 'rows': list(contrasts), 'cone contrast per column': contrasts,
                                                     'patch': '120 px, 140 px pitch, 20 px margin',
                                                     'reading': 'L and M rows fade for protan and deutan, the S row for tritan'}


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    plates()
    palettes()
    cone_contrast()
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
