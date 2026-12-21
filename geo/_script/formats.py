#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyogrio", "geopandas", "rasterio", "shapely", "numpy", "pyais", "aerofiles"]
# ///
# Remaining geo formats from countryinfo_capitals.geojson, oslo.wkt, oslo_walk.gpx and raster/oslo_elevation_epsg25833.tif:
#   wkb/        ISO WKB (little and big endian, Z), PostGIS EWKB with SRID, hex
#   gml/ georss/ mapinfo/ countryinfo_capitals.gdb   GML 3.2, GeoRSS (Atom), MapInfo TAB and MIF, File Geodatabase (GDAL OpenFileGDB)
#   raster/     ASCII grid, NetCDF, GRIB2, PNG with a world file (.pgw)
#   stac/ style/ ais/ igc/ 3d_tiles/   STAC item, MapLibre style, AIS AIVDM sentences, IGC flight log, 3D Tiles 1.1 tileset
#   hostile/    KML NetworkLink to the cloud metadata address, KMZ with a zip-slip entry
# Every output is read back (GDAL, pyais, aerofiles); results in expected.json. COPC: _script/container.sh geo (PDAL).
import json
import math
import os
import shutil
import zipfile
from pathlib import Path

import aerofiles.igc
import geopandas as gpd
import numpy as np
import pyais
import pyogrio
import rasterio
import rasterio.shutil
import rasterio.warp
import shapely
from pyais.encode import encode_dict

os.environ['OGR_CURRENT_DATE'] = '2013-06-24T12:00:00Z'
os.environ['OPENFILEGDB_REPRODUCIBLE_UUID'] = 'YES'  # GDAL option: fixed UUIDs in the .gdb catalog
geo = Path(__file__).resolve().parent.parent
DATE = (2013, 6, 24, 0, 0, 0)
WALK = [(59.9139, 10.7522), (59.9116, 10.7461), (59.9075, 10.7531), (59.9093, 10.7627), (59.9139, 10.7522)]
capitals = gpd.read_file(geo / 'countryinfo_capitals.geojson')
oslo_area = shapely.from_wkt((geo / 'oslo.wkt').read_text().splitlines()[1])
elevation = geo / 'raster/oslo_elevation_epsg25833.tif'
results = {}


def fresh(path):
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def read_vector(path, layer=None):
    info = pyogrio.read_info(path, layer=layer, force_feature_count=True)
    return {'driver': info['driver'], 'features': int(info['features']), 'geometry type': info['geometry_type'], 'crs': info['crs']}


def read_raster(path):
    with rasterio.open(path) as dataset:
        band = dataset.read(1, masked=True)
        return {'driver': dataset.driver, 'size': [dataset.width, dataset.height], 'crs': str(dataset.crs),
                'min': round(float(band.min()), 3), 'max': round(float(band.max()), 3)}


def write_wkb():
    out = geo / 'wkb'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    area_srid = shapely.set_srid(oslo_area, 4326)
    walk_z = shapely.LineString([(lon, lat, 10.0) for lat, lon in WALK])
    files = {
        'oslo_area_iso_le.wkb': shapely.to_wkb(oslo_area, byte_order=1, flavor='iso'),
        'oslo_area_iso_be.wkb': shapely.to_wkb(oslo_area, byte_order=0, flavor='iso'),
        'oslo_area_ewkb_srid4326.ewkb': shapely.to_wkb(area_srid, byte_order=1, include_srid=True, flavor='extended'),
        'oslo_walk_z_iso.wkb': shapely.to_wkb(walk_z, byte_order=1, flavor='iso'),
        'oslo_walk_z_ewkb.ewkb': shapely.to_wkb(walk_z, byte_order=1, flavor='extended'),
    }
    for name, data in files.items():
        (out / name).write_bytes(data)
    (out / 'oslo_area_ewkb_srid4326.hex').write_text(shapely.to_wkb(area_srid, hex=True, include_srid=True, flavor='extended') + '\n')
    for name in sorted(os.listdir(out)):
        data = (out / name).read_bytes()
        geometry = shapely.from_wkb(data.decode().strip() if name.endswith('.hex') else data)
        results[f'wkb/{name}'] = {'geometry': geometry.geom_type, 'srid': int(shapely.get_srid(geometry)), 'has z': bool(shapely.has_z(geometry))}


def zero_dbf_garbage(path):
    # the MapInfo .dat (dBase) writer leaves uninitialised bytes after each field name and in the reserved descriptor bytes
    data = bytearray(path.read_bytes())
    header_length = int.from_bytes(data[8:10], 'little')
    for offset in range(32, header_length - 1, 32):
        if data[offset] == 0x0D:
            break
        name_end = data.index(0, offset, offset + 11) if 0 in data[offset:offset + 11] else offset + 11
        data[name_end:offset + 11] = bytes(offset + 11 - name_end)
        data[offset + 12:offset + 16] = bytes(4)
        data[offset + 18:offset + 32] = bytes(14)
    path.write_bytes(bytes(data))


def write_vector_formats():
    gml = fresh(geo / 'gml/countryinfo_capitals.gml')
    capitals.to_file(gml, driver='GML', FORMAT='GML3.2', engine='pyogrio')
    georss = fresh(geo / 'georss/countryinfo_capitals_rss.xml')
    titles = capitals['capital'].fillna(capitals['name'])
    descriptions = ('capital of ' + capitals['country']).fillna('Oslo walk and area')
    rss = gpd.GeoDataFrame({'title': titles, 'description': descriptions}, geometry=capitals.geometry, crs=4326)
    rss.to_file(georss, driver='GeoRSS', GEOM_DIALECT='SIMPLE', engine='pyogrio')
    tab = fresh(geo / 'mapinfo/countryinfo_capitals.tab')
    capitals.to_file(tab, driver='MapInfo File', engine='pyogrio')
    zero_dbf_garbage(tab.with_suffix('.dat'))
    mif = fresh(geo / 'mapinfo/countryinfo_capitals.mif')
    capitals.to_file(mif, driver='MapInfo File', FORMAT='MIF', engine='pyogrio')
    for path in (gml, georss, tab, mif):
        results[str(path.relative_to(geo))] = read_vector(path)
    # File Geodatabase: one geometry type per layer
    gdb = fresh(geo / 'countryinfo_capitals.gdb')
    for layer, geometry_type in (('capitals', 'Point'), ('oslo_walk', 'LineString'), ('oslo_area', 'Polygon')):
        subset = capitals[capitals.geom_type == geometry_type]
        subset.to_file(gdb, driver='OpenFileGDB', layer=layer, geometry_type=geometry_type, engine='pyogrio')
        results[f'countryinfo_capitals.gdb ({layer})'] = read_vector(gdb, layer=layer)


def write_rasters():
    asc = fresh(geo / 'raster/oslo_elevation_epsg25833.asc')
    rasterio.shutil.copy(elevation, asc, driver='AAIGrid')
    netcdf = fresh(geo / 'raster/oslo_elevation_epsg25833.nc')
    rasterio.shutil.copy(elevation, netcdf, driver='netCDF', WRITE_GDAL_VERSION='NO', WRITE_GDAL_HISTORY='NO')
    grib = fresh(geo / 'raster/oslo_elevation_epsg25833.grib2')
    rasterio.shutil.copy(elevation, grib, driver='GRIB')
    png = fresh(geo / 'raster/oslo_elevation_epsg25833.png')
    with rasterio.open(elevation) as source:
        band = source.read(1, masked=True)
        scaled = np.round((band - band.min()) / (band.max() - band.min()) * 255).filled(0).astype('uint8')
        transform = source.transform
    with rasterio.open(png, 'w', driver='PNG', width=scaled.shape[1], height=scaled.shape[0], count=1, dtype='uint8') as target:
        target.write(scaled, 1)
    # world file: pixel size x, rotation y, rotation x, pixel size y (negative), centre of the upper-left pixel
    (geo / 'raster/oslo_elevation_epsg25833.pgw').write_text('\n'.join(f'{value:.10f}' for value in (
        transform.a, transform.d, transform.b, transform.e, transform.c + transform.a / 2, transform.f + transform.e / 2)) + '\n')
    for leftover in geo.glob('raster/*.aux.xml'):
        leftover.unlink()
    for path in (asc, netcdf, grib):
        results[str(path.relative_to(geo))] = read_raster(path)
    with rasterio.open(png) as dataset:
        results['raster/oslo_elevation_epsg25833.png'] = {'driver': dataset.driver, 'world file transform': list(dataset.transform)[:6]}


def write_stac():
    with rasterio.open(geo / 'raster/oslo_elevation_epsg25833_cog.tif') as dataset:
        bounds, crs_epsg, shape, transform = dataset.bounds, dataset.crs.to_epsg(), [dataset.height, dataset.width], list(dataset.transform)[:6]
    west, south, east, north = rasterio.warp.transform_bounds(f'EPSG:{crs_epsg}', 'EPSG:4326', *bounds)
    footprint = shapely.box(west, south, east, north)
    item = {
        'type': 'Feature', 'stac_version': '1.1.0',
        'stac_extensions': ['https://stac-extensions.github.io/projection/v2.0.0/schema.json'],
        'id': 'oslo-elevation-epsg25833', 'bbox': [round(v, 7) for v in (west, south, east, north)],
        'geometry': json.loads(shapely.to_geojson(shapely.set_precision(footprint, 1e-7))),
        'properties': {'datetime': '2013-06-24T12:00:00Z', 'title': 'Oslo elevation (synthetic)', 'proj:code': f'EPSG:{crs_epsg}',
                       'proj:shape': shape, 'proj:transform': transform},
        'links': [{'rel': 'self', 'href': './oslo_elevation_item.json', 'type': 'application/geo+json'}],
        'assets': {'elevation': {'href': '../raster/oslo_elevation_epsg25833_cog.tif', 'type': 'image/tiff; application=geotiff; profile=cloud-optimized',
                                 'roles': ['data'], 'title': 'Elevation COG'}},
    }
    path = fresh(geo / 'stac/oslo_elevation_item.json')
    path.write_text(json.dumps(item, indent=1) + '\n')


def write_style():
    style = {
        'version': 8, 'name': 'countryinfo capitals',
        'sources': {'capitals': {'type': 'vector', 'url': 'pmtiles://../tiles/countryinfo_capitals.pmtiles', 'minzoom': 0, 'maxzoom': 2},
                    'oslo_walk': {'type': 'geojson', 'data': '../oslo_walk_epsg25833_crs_member.geojson'}},
        'glyphs': 'https://fonts.test-files.example/{fontstack}/{range}.pbf',
        'layers': [
            {'id': 'background', 'type': 'background', 'paint': {'background-color': '#f4f1ea'}},
            {'id': 'capitals', 'type': 'circle', 'source': 'capitals', 'source-layer': 'capitals',
             'paint': {'circle-radius': ['interpolate', ['linear'], ['zoom'], 0, 3, 2, 8], 'circle-color': '#c0392b'}},
            {'id': 'capital-labels', 'type': 'symbol', 'source': 'capitals', 'source-layer': 'capitals',
             'layout': {'text-field': ['get', 'capital'], 'text-font': ['Noto Sans Regular'], 'text-offset': [0, 1.2]}},
            {'id': 'oslo-walk', 'type': 'line', 'source': 'oslo_walk', 'paint': {'line-color': '#2c3e50', 'line-width': 2}},
        ],
    }
    fresh(geo / 'style/countryinfo_capitals_style.json').write_text(json.dumps(style, indent=1) + '\n')


def write_ais():
    mmsi = 257999001
    messages = [
        {'type': 1, 'mmsi': mmsi, 'status': 0, 'lat': WALK[0][0], 'lon': WALK[0][1], 'speed': 3.2, 'course': 225.0, 'heading': 224,
         'second': 0, 'accuracy': 1},
        {'type': 5, 'mmsi': mmsi, 'imo': 9999990, 'callsign': 'LTF01', 'shipname': 'TEST FILES', 'ship_type': 60,
         'to_bow': 20, 'to_stern': 10, 'to_port': 4, 'to_starboard': 4, 'draught': 3.5, 'destination': 'OSLO', 'month': 6, 'day': 24,
         'hour': 12, 'minute': 0},
        {'type': 18, 'mmsi': 257999002, 'lat': WALK[2][0], 'lon': WALK[2][1], 'speed': 5.0, 'course': 90.0, 'heading': 90, 'second': 30},
    ]
    sentences = []
    for message in messages:
        sentences += encode_dict(message, radio_channel='A', talker_id='AI')
    path = fresh(geo / 'ais/aivdm.nmea')
    path.write_text('\r\n'.join(sentences) + '\r\n')
    decoded = [message.decode().asdict() for message in pyais.FileReaderStream(str(path))]
    results['ais/aivdm.nmea'] = [{key: item[key] for key in ('msg_type', 'mmsi', 'lat', 'lon', 'shipname') if key in item} for item in decoded]


def igc_coordinate(value, degrees_width, positive, negative):
    hemisphere = positive if value >= 0 else negative
    value = abs(value)
    degrees = int(value)
    minutes = round((value - degrees) * 60 * 1000)
    return f'{degrees:0{degrees_width}d}{minutes:05d}{hemisphere}'


def write_igc():
    lines = ['ATFX001 test_files flight recorder', 'HFDTEDATE:240613,01', 'HFPLTPILOTINCHARGE:Test Files', 'HFGTYGLIDERTYPE:Walking',
             'HFGIDGLIDERID:TF-1', 'HFDTMGPSDATUM:WGS84', 'HFFTYFRTYPE:test_files,1.0', 'I013638FXA']
    for index, (lat, lon) in enumerate(WALK):
        minutes = index * 5
        lines.append(f'B12{minutes:02d}00{igc_coordinate(lat, 2, "N", "S")}{igc_coordinate(lon, 3, "E", "W")}A0001000010015')
    lines.append('G' + '0' * 32)
    path = fresh(geo / 'igc/oslo_walk.igc')
    path.write_bytes(('\r\n'.join(lines) + '\r\n').encode())
    with path.open() as handle:
        parsed = aerofiles.igc.Reader().read(handle)
    fixes = parsed['fix_records'][1]
    results['igc/oslo_walk.igc'] = {'fixes': len(fixes), 'first': [round(fixes[0]['lat'], 4), round(fixes[0]['lon'], 4)],
                                    'parse errors': {kind: [str(e) for e in records[0]] for kind, records in parsed.items() if records[0]}}


def enu_to_ecef(lat, lon, height):
    a, f = 6378137.0, 1 / 298.257223563
    e2 = f * (2 - f)
    phi, lam = math.radians(lat), math.radians(lon)
    n = a / math.sqrt(1 - e2 * math.sin(phi) ** 2)
    origin = [(n + height) * math.cos(phi) * math.cos(lam), (n + height) * math.cos(phi) * math.sin(lam), (n * (1 - e2) + height) * math.sin(phi)]
    east = [-math.sin(lam), math.cos(lam), 0.0]
    north = [-math.sin(phi) * math.cos(lam), -math.sin(phi) * math.sin(lam), math.cos(phi)]
    up = [math.cos(phi) * math.cos(lam), math.cos(phi) * math.sin(lam), math.sin(phi)]
    return [round(v, 6) for v in east + [0.0] + north + [0.0] + up + [0.0] + origin + [1.0]]


def write_3d_tiles():
    out = geo / '3d_tiles'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    shutil.copyfile(geo.parent / 'model_3d/cube.glb', out / 'cube.glb')
    tileset = {'asset': {'version': '1.1'}, 'geometricError': 100,
               'root': {'transform': enu_to_ecef(WALK[0][0], WALK[0][1], 10.0), 'boundingVolume': {'box': [0.5, 0.5, 0.5, 0.5, 0, 0, 0, 0.5, 0, 0, 0, 0.5]},
                        'geometricError': 0, 'refine': 'ADD', 'content': {'uri': 'cube.glb'}}}
    (out / 'tileset.json').write_text(json.dumps(tileset, indent=1) + '\n')


def write_hostile():
    out = geo / 'hostile'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    (out / 'networklink_cloud_metadata.kml').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<kml xmlns="http://www.opengis.net/kml/2.2">\n<Document>\n'
        '  <name>NetworkLink to the cloud metadata address (SSRF test, test_files)</name>\n'
        '  <NetworkLink>\n    <name>refresh</name>\n    <Link>\n'
        '      <href>http://169.254.169.254/latest/meta-data/iam/security-credentials/</href>\n'
        '      <refreshMode>onInterval</refreshMode>\n      <refreshInterval>60</refreshInterval>\n'
        '    </Link>\n  </NetworkLink>\n</Document>\n</kml>\n')
    document = (geo / 'countryinfo_capitals.kml').read_bytes()
    with zipfile.ZipFile(out / 'zip_slip.kmz', 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo('doc.kml', DATE), document)
        archive.writestr(zipfile.ZipInfo('../../../../tmp/test_files_kmz_zip_slip.kml', DATE),
                         b'<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document><name>zip slip</name></Document></kml>\n')
    results['hostile/zip_slip.kmz'] = {'entries': zipfile.ZipFile(out / 'zip_slip.kmz').namelist(), 'gdal': read_vector(out / 'zip_slip.kmz')}
    results['hostile/networklink_cloud_metadata.kml'] = {'href': 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'}


if __name__ == '__main__':
    write_wkb()
    write_vector_formats()
    write_rasters()
    write_stac()
    write_style()
    write_ais()
    write_igc()
    write_3d_tiles()
    write_hostile()
    (geo / 'expected.json').write_text(json.dumps(results, indent=1, default=str) + '\n')
    print(json.dumps(results, indent=1, default=str)[:3000])
