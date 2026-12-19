#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow", "numpy", "opencv-python-headless"]
# ///
# Resolution and geometry targets (original layouts): Siemens star, circular and hyperbolic zone plates, slanted edge (MTF),
# USAF 1951-style bars, Landolt C acuity chart at a fixed px/arcmin, OpenCV checkerboard, ChArUco, AprilTag 36h11 grid,
# circle grids, lens distortion grids, aliasing stripes. Geometry in expected.json; calibration boards detected back with cv2.
import json
from pathlib import Path

import cv2
import numpy as np
from PIL import Image

out = Path(__file__).resolve().parent.parent
rng = np.random.default_rng(2013)
SS = 8  # supersampling for anti-aliased edges
expected = {}


def save(name, array, meaning):
    Image.fromarray(array).save(out / name, optimize=True)
    expected[name] = meaning


def supersampled(size, coverage):
    """coverage(x, y) -> bool on a supersampled grid of pixel-centre coordinates; returns 8-bit grey (True = black)."""
    w, h = size
    result = np.empty((h, w), dtype=np.uint8)
    for top in range(0, h, 32):  # strips keep the supersampled grid small
        rows = min(32, h - top)
        y, x = np.mgrid[top * SS:(top + rows) * SS, 0:w * SS]
        black = coverage((x + 0.5) / SS, (y + 0.5) / SS).astype(np.float64)
        result[top:top + rows] = (255 * (1 - black.reshape(rows, SS, w, SS).mean(axis=(1, 3)))).round()
    return result


def siemens_star():
    size, spokes = 1024, 144
    c = size / 2
    star = supersampled((size, size), lambda x, y: (np.floor((np.arctan2(y - c, x - c) + np.pi) / (2 * np.pi) * spokes) % 2 == 0)
                        & (np.hypot(x - c, y - c) <= c - 8))
    save('siemens_star_144_sectors_1024.png', star, {'sectors': spokes, 'cycles': spokes // 2, 'radius px': c - 8,
                                                      'resolved radius r -> cycles/px': f'{spokes // 2} / (2 pi r)'})


def zone_plates():
    size = 512
    y, x = np.mgrid[0:size, 0:size].astype(np.float64) + 0.5
    r2 = (x - size / 2) ** 2 + (y - size / 2) ** 2
    k = np.pi / size  # local frequency k r / pi cycles/px: 0.5 (Nyquist) at r = size / 2
    save(f'zone_plate_circular_{size}.png', (127.5 + 127.5 * np.cos(k * r2)).round().astype(np.uint8),
         {'formula': f'I = 127.5 + 127.5 cos(pi r^2 / {size})', 'local frequency': f'r / {size} cycles/px', 'Nyquist at': f'r = {size // 2} (edge midpoints)',
          'reading': 'rings beyond the inscribed circle alias; any rings inside it after scaling = resampler aliasing'})
    save(f'zone_plate_hyperbolic_{size}.png', (127.5 + 127.5 * np.cos(np.pi * x * y / size)).round().astype(np.uint8),
         {'formula': f'I = 127.5 + 127.5 cos(pi x y / {size})', 'local frequency': f'x: y / {2 * size}, y: x / {2 * size} cycles/px', 'Nyquist at': 'far edges'})


def slanted_edge():
    size, angle = 512, 5.0
    t = np.tan(np.radians(angle))
    dark, light = 0.2, 0.8  # ~4:1 contrast as ISO 12233:2017 recommends
    edge = supersampled((size, size), lambda x, y: x - size / 2 < (y - size / 2) * t)
    level = (dark + (light - dark) * edge / 255) * 255
    save('slanted_edge_5deg_512.png', level.round().astype(np.uint8),
         {'angle from vertical deg': angle, 'dark': round(dark * 255), 'light': round(light * 255), 'edge through': [size / 2, size / 2],
          'use': 'slanted-edge MTF (sfrmat, MTF Mapper, imatest); dark on the left'})


def usaf_bars():
    groups, base = range(0, 4), 16.0
    width, height = 1100, 580
    rects = []
    elements = {}
    for gi, group in enumerate(groups):
        x0, y = 30 + gi * 270, 30
        for element in range(1, 7):
            w = base * 2 ** -(group + (element - 1) / 6)
            elements[f'{group}.{element}'] = round(w, 4)
            for b in range(3):  # horizontal bars (vertical resolution)
                rects.append((x0, y + b * 2 * w, x0 + 5 * w, y + b * 2 * w + w))
            for b in range(3):  # vertical bars
                rects.append((x0 + 6 * w + b * 2 * w, y, x0 + 6 * w + b * 2 * w + w, y + 5 * w))
            y += 5 * w + max(8.0, 2 * w)

    def coverage(x, y):
        hit = np.zeros_like(x, dtype=bool)
        for x0, y0, x1, y1 in rects:
            hit |= (x >= x0) & (x < x1) & (y >= y0) & (y < y1)
        return hit
    save(f'usaf1951_style_bars_groups_0_3_{width}x{height}.png', supersampled((width, height), coverage),
         {'bar width px per group.element': elements, 'formula': '16 * 2^-(group + (element - 1) / 6)',
          'layout': 'per element 3 horizontal and 3 vertical bars, bar length 5 widths; groups in columns left to right',
          'note': 'pixel units, not line pairs/mm; widths below 1 px are anti-aliased'})


def landolt_c():
    px_per_arcmin = 4
    acuities = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0, 1.25, 1.6, 2.0]
    width, height = 1400, 1100
    rows, shapes = [], []
    y = 30
    for acuity in acuities:
        gap = px_per_arcmin / acuity
        diameter = 5 * gap
        count = 1 if diameter > 120 else 5
        orientations = [int(o) for o in rng.choice([0, 45, 90, 135, 180, 225, 270, 315], count)]
        total = count * diameter * 2
        x = (width - total) / 2 + diameter / 2
        for o in orientations:
            shapes.append((x + diameter / 2, y + diameter / 2, diameter, gap, o))
            x += diameter * 2
        rows.append({'decimal acuity': acuity, 'gap px': round(gap, 3), 'diameter px': round(diameter, 3), 'gap direction deg (0 = right, counter-clockwise)': orientations})
        y += diameter + max(20, diameter * 0.6)

    def coverage(x, y):
        hit = np.zeros_like(x, dtype=bool)
        for cx, cy, d, gap, o in shapes:
            dx, dy = x - cx, y - cy
            r = np.hypot(dx, dy)
            ring = (r <= d / 2) & (r >= d / 2 - gap)
            a = np.radians(o)
            along, across = dx * np.cos(a) - dy * np.sin(a), dx * np.sin(a) + dy * np.cos(a)
            hit |= ring & ~((along > 0) & (np.abs(across) < gap / 2))
        return hit
    save('landolt_c_chart_4px_per_arcmin_1400x1100.png', supersampled((width, height), coverage),
         {'px per arcmin': px_per_arcmin, 'rows top to bottom': rows,
          'viewing distance for 1 arcmin = 4 px': 'distance = 4 px pitch / tan(1/60 deg) = 13751 px pitches (e.g. 3.78 m at 0.275 mm pitch)'})


def checkerboard():
    cols, rows, square, margin = 10, 7, 80, 80
    w, h = cols * square + 2 * margin, rows * square + 2 * margin
    board = np.full((h, w), 255, dtype=np.uint8)
    for r in range(rows):
        for c in range(cols):
            if (r + c) % 2 == 0:
                board[margin + r * square:margin + (r + 1) * square, margin + c * square:margin + (c + 1) * square] = 0
    found, corners = cv2.findChessboardCorners(board, (cols - 1, rows - 1))
    assert found and len(corners) == (cols - 1) * (rows - 1)
    save(f'checkerboard_{cols - 1}x{rows - 1}_inner_corners_{square}px.png', board,
         {'squares': [cols, rows], 'inner corners (cv2 pattern size)': [cols - 1, rows - 1], 'square px': square, 'margin px': margin,
          'cv2.findChessboardCorners': 'found'})


def charuco():
    dictionary = cv2.aruco.getPredefinedDictionary(cv2.aruco.DICT_5X5_100)
    board = cv2.aruco.CharucoBoard((7, 5), 0.04, 0.03, dictionary)
    image = board.generateImage((1400, 1000), marginSize=50)
    corners, ids, *_ = cv2.aruco.CharucoDetector(board).detectBoard(image)
    assert ids is not None and len(ids) == 6 * 4, ids
    save('charuco_7x5_dict_5x5_100.png', image, {'squares': [7, 5], 'square length m': 0.04, 'marker length m': 0.03, 'dictionary': 'DICT_5X5_100',
                                                 'image px': [1400, 1000], 'margin px': 50, 'cv2 CharucoDetector corners': len(ids)})


def apriltag():
    dictionary = cv2.aruco.getPredefinedDictionary(cv2.aruco.DICT_APRILTAG_36h11)
    board = cv2.aruco.GridBoard((4, 3), 0.06, 0.015, dictionary)
    px_per_m, margin = 4500, 60
    size = (round((4 * 0.06 + 3 * 0.015) * px_per_m) + 2 * margin, round((3 * 0.06 + 2 * 0.015) * px_per_m) + 2 * margin)
    image = board.generateImage(size, marginSize=margin)
    _, ids, _ = cv2.aruco.ArucoDetector(dictionary).detectMarkers(image)
    assert ids is not None and sorted(ids.flatten().tolist()) == list(range(12)), ids
    save('apriltag_36h11_grid_4x3.png', image, {'family': 'tag36h11', 'ids': list(range(12)), 'grid': [4, 3], 'marker length m': 0.06,
                                                'separation m': 0.015, 'image px': list(size), 'margin px': margin, 'cv2 ArucoDetector ids': sorted(ids.flatten().tolist())})


def circle_grids():
    for name, (cols, rows), asymmetric in (('circle_grid_symmetric_7x5', (7, 5), False), ('circle_grid_asymmetric_4x11', (4, 11), True)):
        spacing, radius, margin = 100, 30, 80
        width = margin * 2 + (cols * 2 if asymmetric else cols) * spacing
        height = margin * 2 + rows * spacing
        centres = []
        for r in range(rows):
            for c in range(cols):
                if asymmetric:
                    centres.append((margin + (2 * c + r % 2) * spacing + spacing / 2, margin + r * spacing + spacing / 2))
                else:
                    centres.append((margin + c * spacing + spacing / 2, margin + r * spacing + spacing / 2))
        image = supersampled((width, height), lambda x, y: np.logical_or.reduce([np.hypot(x - cx, y - cy) <= radius for cx, cy in centres]))
        flags = cv2.CALIB_CB_ASYMMETRIC_GRID if asymmetric else cv2.CALIB_CB_SYMMETRIC_GRID
        found, _ = cv2.findCirclesGrid(image, (cols, rows), flags=flags)
        assert found, name
        save(f'{name}.png', image, {'pattern size (cv2)': [cols, rows], 'asymmetric': asymmetric, 'spacing px': spacing, 'radius px': radius,
                                     'cv2.findCirclesGrid': 'found'})


def distortion_grids():
    size, pitch = 1024, 64
    for name, k1 in (('undistorted', 0.0), ('pincushion_k1_minus_0.2', -0.2), ('barrel_k1_plus_0.15', 0.15)):
        def coverage(x, y):
            nx, ny = (x - size / 2) / (size / 2), (y - size / 2) / (size / 2)
            factor = 1 + k1 * (nx ** 2 + ny ** 2)
            ux, uy = nx * factor * size / 2 + size / 2, ny * factor * size / 2 + size / 2
            return (np.abs((ux + pitch / 2) % pitch - pitch / 2) < 1) | (np.abs((uy + pitch / 2) % pitch - pitch / 2) < 1)
        save(f'distortion_grid_{name}_1024.png', supersampled((size, size), coverage),
             {'k1': k1, 'model': 'undistorted = distorted * (1 + k1 r^2), r normalised to half the width, centre (512, 512); in this direction k1 < 0 gives pincushion',
              'grid': f'2-px lines every {pitch} px before distortion'})


def aliasing():
    size = 1024
    y, x = np.mgrid[0:size, 0:size].astype(np.float64) + 0.5
    stripes = (127.5 + 127.5 * np.cos(2 * np.pi * x / 2.2)).round().astype(np.uint8)
    ry, rx = np.mgrid[0:512, 0:512].astype(np.float64) + 0.5
    rings = (127.5 + 127.5 * np.cos(2 * np.pi * np.hypot(rx - 256, ry - 256) / 3.0)).round().astype(np.uint8)
    save('aliasing_stripes_period_2.2px_1024.png', stripes, {'period px': 2.2, 'reading': 'nearest/bilinear 2x downscale shows coarse beats; a proper low-pass gives flat grey'})
    save('aliasing_rings_period_3px_512.png', rings, {'period px': 3.0, 'reading': 'concentric moiré appears when downscaled without filtering'})


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    for step in (siemens_star, zone_plates, slanted_edge, usaf_bars, landolt_c, checkerboard, charuco, apriltag, circle_grids, distortion_grids, aliasing):
        step()
        print(step.__name__)
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
