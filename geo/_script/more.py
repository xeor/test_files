#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["geopandas", "pyogrio", "pyarrow", "pyproj", "shapely", "rasterio", "numpy", "laspy", "lazrs", "osmium",
#                 "topojson", "mapbox-vector-tile", "pmtiles"]
# ///
# More geo formats from countryinfo_capitals.geojson and oslo_walk.gpx: GeoPackage (EPSG:4326 and EPSG:25833 layers),
# FlatGeobuf, GeoParquet, TopoJSON, GeoJSON with a 2008 "crs" member, OSM XML/PBF, NMEA 0183, TCX, FIT,
# vector tiles (MBTiles, PMTiles), GeoTIFF and COG (EPSG:25833), LAS 1.4 and LAZ (EPSG:25833).
import gzip
import json
import math
import os
import sqlite3
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ['OGR_CURRENT_DATE'] = '2013-06-24T12:00:00Z'  # GeoPackage last_change: reproducible files

import geopandas as gpd
import laspy
import mapbox_vector_tile
import numpy as np
import osmium
import rasterio
import topojson
from pmtiles.tile import Compression, TileType, zxy_to_tileid
from pmtiles.writer import Writer as PMTilesWriter
from pyproj import CRS, Transformer
from rasterio.transform import from_origin
from shapely.geometry import LineString, Point, Polygon, box, mapping, shape

geo = Path(__file__).resolve().parent.parent
for sub in ('raster', 'pointcloud', 'tiles'):
    (geo / sub).mkdir(exist_ok=True)
UTM33 = CRS.from_epsg(25833)
to_utm = Transformer.from_crs(4326, 25833, always_xy=True)

# --- Inputs
source = json.loads((geo / 'countryinfo_capitals.geojson').read_text())
capitals = gpd.GeoDataFrame([f['properties'] for f in source['features'] if f['geometry']['type'] == 'Point'],
                            geometry=[shape(f['geometry']) for f in source['features'] if f['geometry']['type'] == 'Point'], crs=4326)
area = next(shape(f['geometry']) for f in source['features'] if f['geometry']['type'] == 'Polygon')
GPX = '{http://www.topografix.com/GPX/1/1}'
track = [(float(p.get('lat')), float(p.get('lon')), float(p.find(GPX + 'ele').text),
          datetime.fromisoformat(p.find(GPX + 'time').text.replace('Z', '+00:00')))
         for p in ET.parse(geo / 'oslo_walk.gpx').getroot().iter(GPX + 'trkpt')]


def haversine(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371008.8 * math.asin(math.sqrt(h))


# One fix per minute, linear between track points; distance from the start in metres
fixes, distance = [], 0.0
for (lat1, lon1, ele, t1), (lat2, lon2, _, t2) in zip(track, track[1:]):
    steps = int((t2 - t1).total_seconds() // 60)
    for step in range(steps):
        f = step / steps
        point = (lat1 + (lat2 - lat1) * f, lon1 + (lon2 - lon1) * f)
        if fixes:
            distance += haversine(fixes[-1][:2], point)
        fixes.append((*point, ele, t1 + timedelta(minutes=step), distance))
last = track[-1]
distance += haversine(fixes[-1][:2], last[:2])
fixes.append((last[0], last[1], last[2], last[3], distance))
walk = LineString([(lon, lat) for lat, lon, *_ in track])
START, END = track[0][3], track[-1][3]

# --- Vector formats
walk_utm = gpd.GeoDataFrame({'name': ['Oslo walk']}, geometry=[walk], crs=4326).to_crs(25833)
area_utm = gpd.GeoDataFrame({'name': ['Oslo area']}, geometry=[area], crs=4326).to_crs(25833)
gpkg = geo / 'countryinfo_capitals_and_oslo.gpkg'
gpkg.unlink(missing_ok=True)
capitals.to_file(gpkg, layer='capitals', driver='GPKG')
walk_utm.to_file(gpkg, layer='oslo_walk_epsg25833', driver='GPKG')
area_utm.to_file(gpkg, layer='oslo_area_epsg25833', driver='GPKG')
fgb = geo / 'countryinfo_capitals.fgb'
fgb.unlink(missing_ok=True)
capitals.to_file(fgb, driver='FlatGeobuf')
capitals.to_parquet(geo / 'countryinfo_capitals.parquet', schema_version='1.1.0', write_covering_bbox=True)

# TopoJSON: Oslo area split in two halves that share one arc
west, south, east, north = area.bounds
middle = (west + east) / 2
halves = gpd.GeoDataFrame({'name': ['west', 'east']}, geometry=[box(west, south, middle, north), box(middle, south, east, north)], crs=4326)
(geo / 'oslo_area_halves.topojson').write_text(topojson.Topology(halves, prequantize=False).to_json() + '\n')

# GeoJSON (2008 spec) with a named CRS: RFC 7946 removed "crs" and requires WGS 84
(geo / 'oslo_walk_epsg25833_crs_member.geojson').write_text(json.dumps({
    'type': 'FeatureCollection', 'crs': {'type': 'name', 'properties': {'name': 'urn:ogc:def:crs:EPSG::25833'}},
    'features': [{'type': 'Feature', 'properties': {'name': 'Oslo walk'},
                  'geometry': {'type': 'LineString', 'coordinates': [[round(x, 2), round(y, 2)] for x, y in walk_utm.geometry[0].coords]}}]},
    indent=2) + '\n')

# --- OpenStreetMap: track points as nodes, a footway around them
osm_time = START.replace(tzinfo=timezone.utc)
for suffix in ('osm', 'osm.pbf'):
    path = geo / f'oslo_walk.{suffix}'
    path.unlink(missing_ok=True)
    with osmium.SimpleWriter(str(path)) as writer:
        for index, (lat, lon, *_) in enumerate(track[:-1], start=1):
            tags = {'name': 'Oslo walk start', 'tourism': 'viewpoint'} if index == 1 else {}
            writer.add_node(osmium.osm.mutable.Node(id=index, location=(lon, lat), version=1, visible=True, changeset=1,
                                                    timestamp=osm_time, uid=1, user='test_files', tags=tags))
        writer.add_way(osmium.osm.mutable.Way(id=100, nodes=[1, 2, 3, 4, 1], version=1, visible=True, changeset=1, timestamp=osm_time,
                                              uid=1, user='test_files', tags={'highway': 'footway', 'name': 'Oslo walk'}))


# --- NMEA 0183: GGA and RMC per fix, GSA and GSV at the start
def nmea(body):
    checksum = 0
    for char in body.encode():
        checksum ^= char
    return f'${body}*{checksum:02X}\r\n'


def nmea_coordinates(lat, lon):
    def part(value, degrees_width):
        degrees = int(abs(value))
        return f'{degrees:0{degrees_width}d}{(abs(value) - degrees) * 60:07.4f}'
    return f"{part(lat, 2)},{'N' if lat >= 0 else 'S'},{part(lon, 3)},{'E' if lon >= 0 else 'W'}"


sentences = [nmea('GPGSA,A,3,04,05,09,12,,,,,,,,,2.5,1.3,2.1'),
             nmea('GPGSV,2,1,05,04,40,083,46,05,17,308,41,09,69,216,48,12,07,344,35'), nmea('GPGSV,2,2,05,25,52,140,44')]
previous = None
for lat, lon, ele, when, _ in fixes:
    hhmmss = when.strftime('%H%M%S.00')
    speed_knots, course = 0.0, 0.0
    if previous:
        speed_knots = haversine(previous, (lat, lon)) / 60 * 1.943844
        y = math.sin(math.radians(lon - previous[1])) * math.cos(math.radians(lat))
        x = (math.cos(math.radians(previous[0])) * math.sin(math.radians(lat))
             - math.sin(math.radians(previous[0])) * math.cos(math.radians(lat)) * math.cos(math.radians(lon - previous[1])))
        course = (math.degrees(math.atan2(y, x)) + 360) % 360
    sentences.append(nmea(f'GPGGA,{hhmmss},{nmea_coordinates(lat, lon)},1,05,1.3,{ele:.1f},M,39.0,M,,'))
    sentences.append(nmea(f"GPRMC,{hhmmss},A,{nmea_coordinates(lat, lon)},{speed_knots:.2f},{course:.1f},{when.strftime('%d%m%y')},,,A"))
    previous = (lat, lon)
(geo / 'oslo_walk.nmea').write_bytes(''.join(sentences).encode())

# --- TCX (Garmin Training Center v2)
trackpoints = ''.join(f'''          <Trackpoint>
            <Time>{when.strftime('%Y-%m-%dT%H:%M:%SZ')}</Time>
            <Position><LatitudeDegrees>{lat:.6f}</LatitudeDegrees><LongitudeDegrees>{lon:.6f}</LongitudeDegrees></Position>
            <AltitudeMeters>{ele:.1f}</AltitudeMeters>
            <DistanceMeters>{dist:.1f}</DistanceMeters>
          </Trackpoint>
''' for lat, lon, ele, when, dist in fixes)
total_seconds = (END - START).total_seconds()
(geo / 'oslo_walk.tcx').write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<TrainingCenterDatabase xmlns="http://www.garmin.com/xmlschemas/TrainingCenterDatabase/v2">
  <Activities>
    <Activity Sport="Other">
      <Id>{START.strftime('%Y-%m-%dT%H:%M:%SZ')}</Id>
      <Lap StartTime="{START.strftime('%Y-%m-%dT%H:%M:%SZ')}">
        <TotalTimeSeconds>{total_seconds:.1f}</TotalTimeSeconds>
        <DistanceMeters>{distance:.1f}</DistanceMeters>
        <Calories>90</Calories>
        <Intensity>Active</Intensity>
        <TriggerMethod>Manual</TriggerMethod>
        <Track>
{trackpoints}        </Track>
      </Lap>
      <Creator xsi:type="Device_t" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><Name>test_files</Name><UnitId>1</UnitId><ProductID>0</ProductID></Creator>
    </Activity>
  </Activities>
</TrainingCenterDatabase>
''')

# --- FIT activity (Garmin Flexible and Interoperable Data Transfer), built by hand
FIT_EPOCH = 631065600  # 1989-12-31T00:00:00Z
CRC_TABLE = [0x0000, 0xCC01, 0xD801, 0x1400, 0xF001, 0x3C00, 0x2800, 0xE401, 0xA001, 0x6C00, 0x7800, 0xB401, 0x5000, 0x9C01, 0x8801, 0x4400]
ENUM, UINT8, UINT16, SINT32, UINT32, UINT32Z = 0x00, 0x02, 0x84, 0x85, 0x86, 0x8C
FORMAT = {ENUM: 'B', UINT8: 'B', UINT16: 'H', SINT32: 'i', UINT32: 'I', UINT32Z: 'I'}


def fit_crc(data, crc=0):
    for byte in data:
        for nibble in (byte & 0xF, byte >> 4):
            tmp = CRC_TABLE[crc & 0xF]
            crc = ((crc >> 4) & 0x0FFF) ^ tmp ^ CRC_TABLE[nibble]
    return crc


def fit_time(when):
    return int(when.timestamp()) - FIT_EPOCH


def semicircles(degrees):
    return round(degrees * 2 ** 31 / 180)


records, defined = b'', {}


def fit_message(local, global_number, fields):
    """fields: [(field number, base type, value)]; writes a definition when the layout changes."""
    global records
    layout = (global_number, tuple((number, kind) for number, kind, _ in fields))
    if defined.get(local) != layout:
        definition = struct.pack('<BBBHB', 0x40 | local, 0, 0, global_number, len(fields))
        definition += b''.join(struct.pack('<BBB', number, struct.calcsize(FORMAT[kind]), kind) for number, kind, _ in fields)
        records += definition
        defined[local] = layout
    records += bytes([local]) + b''.join(struct.pack('<' + FORMAT[kind], value) for _, kind, value in fields)


start_fit, end_fit = fit_time(START), fit_time(END)
fit_message(0, 0, [(0, ENUM, 4), (1, UINT16, 255), (2, UINT16, 0), (3, UINT32Z, 13062401), (4, UINT32, start_fit)])  # file_id: activity
fit_message(1, 21, [(253, UINT32, start_fit), (0, ENUM, 0), (1, ENUM, 0)])  # event: timer start
for lat, lon, ele, when, dist in fixes:  # record
    fit_message(2, 20, [(253, UINT32, fit_time(when)), (0, SINT32, semicircles(lat)), (1, SINT32, semicircles(lon)),
                        (2, UINT16, round((ele + 500) * 5)), (5, UINT32, round(dist * 100))])
fit_message(1, 21, [(253, UINT32, end_fit), (0, ENUM, 0), (1, ENUM, 4)])  # event: timer stop all
elapsed = round(total_seconds * 1000)
fit_message(3, 19, [(253, UINT32, end_fit), (2, UINT32, start_fit), (7, UINT32, elapsed), (8, UINT32, elapsed),
                    (9, UINT32, round(distance * 100)), (0, ENUM, 9), (1, ENUM, 1)])  # lap
fit_message(4, 18, [(253, UINT32, end_fit), (2, UINT32, start_fit), (7, UINT32, elapsed), (8, UINT32, elapsed),
                    (9, UINT32, round(distance * 100)), (5, ENUM, 11), (6, ENUM, 0), (25, UINT16, 0), (26, UINT16, 1),
                    (0, ENUM, 8), (1, ENUM, 1)])  # session: walking
fit_message(5, 34, [(253, UINT32, end_fit), (0, UINT32, elapsed), (1, UINT16, 1), (2, ENUM, 0), (3, ENUM, 26), (4, ENUM, 1),
                    (5, UINT32, end_fit + 7200)])  # activity, local time UTC+2
header = struct.pack('<BBHI4s', 14, 0x20, 2132, len(records), b'.FIT')
header += struct.pack('<H', fit_crc(header))
fit = header + records
(geo / 'oslo_walk.fit').write_bytes(fit + struct.pack('<H', fit_crc(fit)))

# --- Vector tiles of the capitals, zoom 0-2, gzip-compressed MVT, as MBTiles and PMTiles
EXTENT = 4096


def tile_xy(lon, lat, zoom):
    n = 2 ** zoom
    x = (lon + 180) / 360 * n
    y = (1 - math.asinh(math.tan(math.radians(lat))) / math.pi) / 2 * n
    return x, y


tiles = {}
for zoom in range(3):
    by_tile = {}
    for _, row in capitals.iterrows():
        x, y = tile_xy(row.geometry.x, row.geometry.y, zoom)
        by_tile.setdefault((int(x), int(y)), []).append({
            'geometry': Point(round((x - int(x)) * EXTENT), round((1 - (y - int(y))) * EXTENT)),  # MVT y axis up in this API
            'properties': {'country': row['country'], 'capital': row['capital']}})
    for (x, y), features in by_tile.items():
        tile = mapbox_vector_tile.encode([{'name': 'capitals', 'features': features}], default_options={'extents': EXTENT})
        tiles[(zoom, x, y)] = gzip.compress(tile, mtime=0)
lons, lats = capitals.geometry.x, capitals.geometry.y
bounds = [float(lons.min()), float(lats.min()), float(lons.max()), float(lats.max())]
vector_layers = [{'id': 'capitals', 'fields': {'country': 'String', 'capital': 'String'}, 'minzoom': 0, 'maxzoom': 2}]
mbtiles = geo / 'tiles' / 'countryinfo_capitals.mbtiles'
mbtiles.unlink(missing_ok=True)
with sqlite3.connect(mbtiles) as db:
    db.execute('CREATE TABLE metadata (name TEXT, value TEXT)')
    db.execute('CREATE TABLE tiles (zoom_level INTEGER, tile_column INTEGER, tile_row INTEGER, tile_data BLOB)')
    db.execute('CREATE UNIQUE INDEX tile_index ON tiles (zoom_level, tile_column, tile_row)')
    db.executemany('INSERT INTO metadata VALUES (?, ?)', [
        ('name', 'countryinfo capitals'), ('format', 'pbf'), ('type', 'overlay'), ('version', '1'), ('minzoom', '0'), ('maxzoom', '2'),
        ('bounds', ','.join(f'{b:g}' for b in bounds)), ('center', '0,0,0'), ('json', json.dumps({'vector_layers': vector_layers}))])
    db.executemany('INSERT INTO tiles VALUES (?, ?, ?, ?)', [(z, x, 2 ** z - 1 - y, data) for (z, x, y), data in sorted(tiles.items())])
db.close()
with open(geo / 'tiles' / 'countryinfo_capitals.pmtiles', 'wb') as f:
    writer = PMTilesWriter(f)
    for (z, x, y), data in sorted(tiles.items(), key=lambda item: zxy_to_tileid(*item[0])):
        writer.write_tile(zxy_to_tileid(z, x, y), data)
    writer.finalize({'tile_type': TileType.MVT, 'tile_compression': Compression.GZIP, 'min_zoom': 0, 'max_zoom': 2,
                     'min_lon_e7': round(bounds[0] * 1e7), 'min_lat_e7': round(bounds[1] * 1e7), 'max_lon_e7': round(bounds[2] * 1e7),
                     'max_lat_e7': round(bounds[3] * 1e7), 'center_zoom': 0, 'center_lon_e7': 0, 'center_lat_e7': 0},
                    {'name': 'countryinfo capitals', 'vector_layers': vector_layers})

# --- Raster: 64x64 synthetic elevation (Float32, 10 m) around the walk, EPSG:25833; GeoTIFF and Cloud Optimized GeoTIFF
cx, cy = to_utm.transform(track[0][1], track[0][0])
size, pixel = 64, 10.0
origin_x, origin_y = round(cx - size * pixel / 2), round(cy + size * pixel / 2)
xs, ys = np.meshgrid(np.arange(size), np.arange(size))
elevation = (10 + 80 * np.exp(-(((xs - 40) / 14) ** 2 + ((ys - 20) / 10) ** 2)) + 0.05 * xs).astype('float32')
elevation[0, 0] = -9999
profile = {'driver': 'GTiff', 'width': size, 'height': size, 'count': 1, 'dtype': 'float32', 'crs': UTM33, 'nodata': -9999,
           'transform': from_origin(origin_x, origin_y, pixel, pixel), 'compress': 'deflate', 'predictor': 3}
with rasterio.Env(GDAL_PAM_ENABLED='NO'):
    with rasterio.open(geo / 'raster' / 'oslo_elevation_epsg25833.tif', 'w', **profile) as dst:
        dst.write(elevation, 1)
        dst.update_tags(TIFFTAG_DATETIME='2013:06:24 12:00:00', TIFFTAG_SOFTWARE='test_files')
    cog_profile = {**profile, 'driver': 'COG', 'blocksize': 256, 'overview_resampling': 'average'}
    cog_profile.pop('predictor')
    with rasterio.open(geo / 'raster' / 'oslo_elevation_epsg25833_cog.tif', 'w', **cog_profile) as dst:
        dst.write(elevation, 1)

# --- Point cloud: 400 points on the same surface plus 100 points on a "building", LAS 1.4 point format 6, EPSG:25833
rng = np.random.default_rng(20130624)
ground = rng.uniform(0, size * pixel, (400, 2))
building = rng.uniform([200, 400], [260, 460], (100, 2))
points = np.vstack([ground, building])
z = 10 + 80 * np.exp(-(((points[:, 0] / pixel - 40) / 14) ** 2 + ((points[:, 1] / pixel - 20) / 10) ** 2))
z[400:] += 15
header = laspy.LasHeader(point_format=6, version='1.4')
header.scales = np.array([0.01, 0.01, 0.01])
header.offsets = np.array([origin_x, origin_y - size * pixel, 0])
header.add_crs(UTM33)
header.system_identifier = 'test_files'
header.generating_software = 'test_files'
header.creation_date = START.date()
las = laspy.LasData(header)
las.x = origin_x + points[:, 0]
las.y = origin_y - points[:, 1]
las.z = z
las.classification = np.r_[np.full(400, 2), np.full(100, 6)].astype(np.uint8)  # 2 ground, 6 building
las.intensity = rng.integers(100, 4000, 500).astype(np.uint16)
las.gps_time = np.linspace(0, 10, 500)
las.write(geo / 'pointcloud' / 'oslo_epsg25833.las')
las.write(geo / 'pointcloud' / 'oslo_epsg25833.laz', laz_backend=laspy.LazBackend.Lazrs)
