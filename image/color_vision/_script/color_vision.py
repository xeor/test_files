#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "colour-science"]
# ///
# Colour vision test material with a known answer (original designs, not Ishihara copies):
# - dot plates: Poisson-disk dots, figure colour = background + an offset the targeted observer cannot see
#   (protan/deutan: null space of the Machado 2009 matrix; tritan: S-cone isolating), random lightness per dot;
#   control plate: lightness figure, visible to all
# - each plate simulated (Machado 2009 protanopia, deuteranopia, tritanomaly; achromatopsia = luminance)
# - palettes that collapse under CVD (status colours, diverging map legend) with protan/deutan/tritan at 100 % and 50 %
# - cone-contrast patches (L, M, S isolating) on grey
# expected.json: readings per observer and the measured figure/background difference.
import json
import warnings
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

warnings.filterwarnings('ignore', module='colour')
import colour  # noqa: E402

out = Path(__file__).resolve().parent.parent
rng = np.random.default_rng(2013)
SIZE, RADIUS = 600, 280
SRGB_TO_XYZ = np.array([[0.4124, 0.3576, 0.1805], [0.2126, 0.7152, 0.0722], [0.0193, 0.1192, 0.9505]])
XYZ_TO_LMS = np.array([[0.4002, 0.7076, -0.0808], [-0.2263, 1.1653, 0.0457], [0.0, 0.0, 0.9182]])  # Hunt-Pointer-Estevez
RGB_TO_LMS = XYZ_TO_LMS @ SRGB_TO_XYZ
MACHADO = {'protanopia': ('Protanomaly', 1.0), 'deuteranopia': ('Deuteranomaly', 1.0), 'tritanomaly (Machado, full shift)': ('Tritanomaly', 1.0),
           'protanomaly 50 %': ('Protanomaly', 0.5), 'deuteranomaly 50 %': ('Deuteranomaly', 0.5), 'tritanomaly 50 %': ('Tritanomaly', 0.5)}
PLATE_SIMULATIONS = ['protanopia', 'deuteranopia', 'tritanomaly (Machado, full shift)', 'achromatopsia']
expected = {'model': f'colour-science {colour.__version__} Machado 2009 on linear sRGB; achromatopsia = Rec. 709 luminance; cones: Hunt-Pointer-Estevez'}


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


def null_direction(deficiency):
    return np.linalg.svd(colour.blindness.matrix_cvd_Machado2009(deficiency, 1.0))[2][-1]


def cone_direction(cone):
    return np.linalg.inv(RGB_TO_LMS) @ np.eye(3)[cone]


def poisson_dots():
    """Dart throwing in a disc; returns (x, y, r) with radii 5..12 px."""
    dots = []
    grid = {}
    cell = 24
    for _ in range(60000):
        r = rng.uniform(5, 12)
        angle, dist = rng.uniform(0, 2 * np.pi), RADIUS * np.sqrt(rng.uniform())
        x, y = SIZE / 2 + dist * np.cos(angle), SIZE / 2 + dist * np.sin(angle)
        if dist + r > RADIUS:
            continue
        gx, gy = int(x // cell), int(y // cell)
        if any(np.hypot(x - ox, y - oy) < r + orr + 1.5 for dx in (-1, 0, 1) for dy in (-1, 0, 1) for ox, oy, orr in grid.get((gx + dx, gy + dy), [])):
            continue
        dots.append((x, y, r))
        grid.setdefault((gx, gy), []).append((x, y, r))
    return dots


SEGMENTS = {'a': (0, 0, 1, 0), 'b': (1, 0, 1, 1), 'c': (1, 1, 1, 2), 'd': (0, 2, 1, 2), 'e': (0, 1, 0, 2), 'f': (0, 0, 0, 1), 'g': (0, 1, 1, 1)}
DIGITS = {'2': 'abged', '3': 'abgcd', '5': 'afgcd', '6': 'afgedc', '7': 'abc', '8': 'abcdefg', '9': 'abcdfg'}


def figure_mask(figure):
    mask = Image.new('L', (SIZE, SIZE), 0)
    draw = ImageDraw.Draw(mask)
    if figure == 'path':
        points = [(110 + t, SIZE / 2 + 110 * np.sin(t / 60)) for t in range(0, 381, 4)]
        draw.line(points, fill=255, width=46, joint='curve')
    else:
        width, height, stroke = 180, 300, 48
        for i, digit in enumerate(figure):
            left = SIZE / 2 - (len(figure) * (width + 60) - 60) / 2 + i * (width + 60)
            top = SIZE / 2 - height / 2
            for segment in DIGITS[digit]:
                x0, y0, x1, y1 = SEGMENTS[segment]
                draw.line([(left + x0 * width, top + y0 * height / 2), (left + x1 * width, top + y1 * height / 2)], fill=255, width=stroke)
                for x, y in ((x0, y0), (x1, y1)):
                    cx, cy = left + x * width, top + y * height / 2
                    draw.ellipse([cx - stroke / 2, cy - stroke / 2, cx + stroke / 2, cy + stroke / 2], fill=255)
    return np.array(mask) > 0


def plate(name, figure, background_srgb, offset, reading):
    dots, mask = poisson_dots(), figure_mask(figure)
    background = to_linear(background_srgb)
    lightness = rng.uniform(0.8, 1.2, len(dots))
    linear = np.ones((SIZE, SIZE, 3))
    canvas = Image.new('RGB', (SIZE, SIZE), (255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    labels = []
    for (x, y, r), k in zip(dots, lightness):
        inside = mask[int(y), int(x)]
        colour_linear = (background + (offset if inside else 0)) * k
        assert colour_linear.min() >= 0 and colour_linear.max() <= 1, (name, colour_linear)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=tuple(int(v) for v in to_srgb8(colour_linear)))
        labels.append((inside, colour_linear))
    canvas.save(out / f'plate_{name}.png', optimize=True)
    figure_mean = np.mean([c for inside, c in labels if inside], axis=0)
    ground_mean = np.mean([c for inside, c in labels if not inside], axis=0)

    def difference(linear_pair):
        a, b = (colour.XYZ_to_Lab(colour.sRGB_to_XYZ(colour.cctf_encoding(v))) for v in linear_pair)
        return round(float(colour.delta_E(a, b, method='CIE 2000')), 2)

    contrast = {'normal': difference((figure_mean, ground_mean))}
    source = np.array(canvas).astype(np.float64)
    for simulation in PLATE_SIMULATIONS:
        Image.fromarray(to_srgb8(simulate(to_linear(source), simulation))).save(
            out / f'plate_{name}__{simulation.split(" ")[0]}.png', optimize=True)
        contrast[simulation] = difference((simulate(figure_mean, simulation), simulate(ground_mean, simulation)))
    expected[f'plate_{name}.png'] = {'figure': figure, 'reading': reading, 'dots': len(dots),
                                     'figure vs background mean colour, CIEDE2000': contrast,
                                     'simulated files': [f'plate_{name}__{s.split(" ")[0]}.png' for s in PLATE_SIMULATIONS]}
    print(name, contrast)


def plates():
    orange_grey = (150, 120, 100)
    plate('control_8', '8', orange_grey, -0.45 * to_linear(orange_grey), {'everyone': '8 (darker dots)'})
    protan = null_direction('Protanomaly')
    plate('protan_hidden_5', '5', orange_grey, 0.11 * protan / np.abs(protan).max() * np.sign(protan[0]),
          {'normal': '5', 'protanopia': 'nothing', 'deuteranopia': '5 (weaker)'})
    deutan = null_direction('Deuteranomaly')
    plate('deutan_hidden_6', '6', orange_grey, 0.11 * deutan / np.abs(deutan).max() * np.sign(deutan[0]),
          {'normal': '6', 'deuteranopia': 'nothing', 'protanopia': '6 (weaker)'})
    tritan = cone_direction(2)
    plate('tritan_hidden_path', 'path', (120, 140, 120), 0.12 * tritan / np.abs(tritan).max() * np.sign(tritan[2]),
          {'normal': 'a winding path', 'tritanopia': 'nothing (S-cone isolating)'})
    plate('protan_hidden_29', '29', orange_grey, 0.11 * protan / np.abs(protan).max() * np.sign(protan[0]),
          {'normal': '29', 'protanopia': 'nothing'})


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
