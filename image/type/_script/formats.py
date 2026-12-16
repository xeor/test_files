#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pillow"]
# ///
from pathlib import Path

from PIL import Image, ImageDraw

out = Path(__file__).resolve().parent.parent
blue = Image.open(out / 'blue_200x200.png').convert('RGB')

blue.save(out / 'blue_200x200.gif')
blue.save(out / 'blue_200x200.webp', lossless=True)
blue.save(out / 'blue_200x200.avif')
blue.save(out / 'blue_200x200.bmp')
blue.save(out / 'blue_200x200.tiff')
blue.save(out / 'blue_16-32-48.ico', sizes=[(16, 16), (32, 32), (48, 48)])

frames = [Image.new('RGB', (200, 200), color) for color in ('red', 'green', 'blue')]
frames[0].save(out / 'red_green_blue_animated_200x200.gif', save_all=True, append_images=frames[1:], duration=500, loop=0)

# Upright: 100x200 with a red bar at the top. Stored rotated 90 degrees counter-clockwise,
# EXIF orientation 6 tells the viewer to rotate it back. Correct rendering: red bar on top.
upright = Image.new('RGB', (100, 200), 'white')
ImageDraw.Draw(upright).rectangle((0, 0, 99, 39), fill='red')
exif = Image.Exif()
exif[0x0112] = 6
upright.rotate(90, expand=True).save(out / 'exif_orientation_6_red_bar_on_top_100x200.jpg', exif=exif, quality=90)
