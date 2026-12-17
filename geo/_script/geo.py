#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyshp"]
# ///
# Capitals of the countries in data/countryinfo, plus a track and polygon edge cases
import csv
import json
import zipfile
from pathlib import Path

import shapefile

root = Path(__file__).resolve().parent.parent
edge = root / 'edge_case'
edge.mkdir(exist_ok=True)
(root / 'shapefile').mkdir(exist_ok=True)

capitals = [
    ('china', 'Beijing', 39.9042, 116.4074),
    ('india', 'New Delhi', 28.6139, 77.2090),
    ('usa', 'Washington, D.C.', 38.9072, -77.0369),
    ('indonesia', 'Jakarta', -6.2088, 106.8456),
    ('brazil', 'Brasília', -15.7939, -47.8828),
]
# A walk around Oslo city centre
track = [(59.9139, 10.7522), (59.9116, 10.7461), (59.9075, 10.7531), (59.9093, 10.7627), (59.9139, 10.7522)]
times = [f'2013-06-24T12:{minute:02d}:00Z' for minute in range(0, 25, 5)]
area = [(10.70, 59.90), (10.80, 59.90), (10.80, 59.95), (10.70, 59.95), (10.70, 59.90)]


def feature(geometry, **properties):
    return {'type': 'Feature', 'geometry': geometry, 'properties': properties}


def collection(features):
    return json.dumps({'type': 'FeatureCollection', 'features': features}, indent=2, ensure_ascii=False) + '\n'


points = [feature({'type': 'Point', 'coordinates': [lon, lat]}, country=country, capital=name) for country, name, lat, lon in capitals]
line = feature({'type': 'LineString', 'coordinates': [[lon, lat] for lat, lon in track]}, name='Oslo walk')
polygon = feature({'type': 'Polygon', 'coordinates': [area]}, name='Oslo area')
(root / 'countryinfo_capitals.geojson').write_text(collection(points + [line, polygon]))
(root / 'countryinfo_capitals.ndgeojson').write_text(''.join(json.dumps(item, ensure_ascii=False) + '\n' for item in points))

with (root / 'countryinfo_capitals.csv').open('w', newline='') as file:
    writer = csv.writer(file)
    writer.writerow(['country', 'capital', 'latitude', 'longitude', 'wkt'])
    for country, name, lat, lon in capitals:
        writer.writerow([country, name, lat, lon, f'POINT ({lon} {lat})'])
(root / 'oslo.wkt').write_text(
    f'LINESTRING ({", ".join(f"{lon} {lat}" for lat, lon in track)})\n'
    f'POLYGON (({", ".join(f"{lon} {lat}" for lon, lat in area)}))\n'
)

placemarks = ''.join(
    f'    <Placemark><name>{name}</name><description>{country}</description><Point><coordinates>{lon},{lat},0</coordinates></Point></Placemark>\n'
    for country, name, lat, lon in capitals
)
kml = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<kml xmlns="http://www.opengis.net/kml/2.2">\n  <Document>\n    <name>countryinfo capitals</name>\n'
    + placemarks
    + '    <Placemark><name>Oslo walk</name><LineString><coordinates>'
    + ' '.join(f'{lon},{lat},0' for lat, lon in track)
    + '</coordinates></LineString></Placemark>\n  </Document>\n</kml>\n'
)
(root / 'countryinfo_capitals.kml').write_text(kml)
with zipfile.ZipFile(root / 'countryinfo_capitals.kmz', 'w', zipfile.ZIP_DEFLATED) as kmz:
    kmz.writestr(zipfile.ZipInfo('doc.kml', (2013, 6, 24, 0, 0, 0)), kml)

waypoints = ''.join(f'  <wpt lat="{lat}" lon="{lon}"><name>{name}</name></wpt>\n' for _, name, lat, lon in capitals)
trackpoints = ''.join(f'      <trkpt lat="{lat}" lon="{lon}"><ele>10</ele><time>{time}</time></trkpt>\n' for (lat, lon), time in zip(track, times))
(root / 'oslo_walk.gpx').write_text(
    '<?xml version="1.0" encoding="UTF-8"?>\n<gpx version="1.1" creator="test_files" xmlns="http://www.topografix.com/GPX/1/1">\n'
    + waypoints
    + '  <trk>\n    <name>Oslo walk</name>\n    <trkseg>\n' + trackpoints + '    </trkseg>\n  </trk>\n</gpx>\n'
)

with shapefile.Writer(str(root / 'shapefile' / 'countryinfo_capitals'), shapeType=shapefile.POINT) as shp:
    shp.field('country', 'C', 20)
    shp.field('capital', 'C', 40)
    for country, name, lat, lon in capitals:
        shp.point(lon, lat)
        shp.record(country, name)
(root / 'shapefile' / 'countryinfo_capitals.prj').write_text(
    'GEOGCS["WGS 84",DATUM["WGS_1984",SPHEROID["WGS 84",6378137,298.257223563]],PRIMEM["Greenwich",0],UNIT["degree",0.0174532925199433]]'
)
(root / 'shapefile' / 'countryinfo_capitals.cpg').write_text('UTF-8')

edge_cases = {
    'antimeridian_crossing_polygon.geojson': [feature({'type': 'Polygon', 'coordinates': [[[179, -16], [-179, -16], [-179, -18], [179, -18], [179, -16]]]}, name='Fiji, crosses 180')],
    'self_intersecting_bowtie_polygon.geojson': [feature({'type': 'Polygon', 'coordinates': [[[0, 0], [10, 10], [10, 0], [0, 10], [0, 0]]]}, name='bowtie')],
    'clockwise_exterior_ring.geojson': [feature({'type': 'Polygon', 'coordinates': [list(reversed(area))]}, name='wrong winding (RFC 7946)')],
    'unclosed_ring.geojson': [feature({'type': 'Polygon', 'coordinates': [area[:-1]]}, name='first != last')],
    'latitude_longitude_swapped.geojson': [feature({'type': 'Point', 'coordinates': [lat, lon]}, capital=name) for _, name, lat, lon in capitals],
    'coordinates_out_of_range.geojson': [feature({'type': 'Point', 'coordinates': [200, 95]}, name='lon 200, lat 95')],
    'polygon_around_north_pole.geojson': [feature({'type': 'Polygon', 'coordinates': [[[-180, 80], [-90, 80], [0, 80], [90, 80], [180, 80], [-180, 80]]]}, name='north pole cap')],
    'null_island_and_empty_geometry.geojson': [feature({'type': 'Point', 'coordinates': [0, 0]}, name='Null Island'), feature(None, name='null geometry'), feature({'type': 'GeometryCollection', 'geometries': []}, name='empty')],
    'high_precision_and_3d.geojson': [feature({'type': 'Point', 'coordinates': [10.752245678901234567, 59.913868901234567, 23.5]}, name='17 decimals and elevation')],
}
for name, features in edge_cases.items():
    (edge / name).write_text(collection(features))
