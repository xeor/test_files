#!/usr/bin/env python3
# Runs in _script/Containerfile (_script/container.sh geo): LAS -> COPC with PDAL, then validates 3d_tiles/, style/ and stac/ with
# 3d-tiles-validator, gl-style-validate and the STAC JSON schemas (fetched at build). Results in expected_tools.json.
import json
import subprocess
import tempfile
from pathlib import Path

import jsonschema
from referencing import Registry, Resource

geo = Path(__file__).resolve().parent.parent
SCHEMAS = Path('/opt/schemas')
results = {}


def run(command):
    result = subprocess.run(command, cwd=geo, capture_output=True, text=True)
    return result.returncode, (result.stdout + result.stderr).strip()


def copc():
    target = geo / 'pointcloud/oslo_epsg25833.copc.laz'
    target.unlink(missing_ok=True)
    code, text = run(['pdal', 'translate', 'pointcloud/oslo_epsg25833.las', str(target.relative_to(geo)), '--writers.copc.forward=all'])
    _, info = run(['pdal', 'info', '--summary', str(target.relative_to(geo))])
    summary = json.loads(info)['summary'] if info.startswith('{') else info
    results['pointcloud/oslo_epsg25833.copc.laz'] = {'pdal translate exit code': code, 'output': text,
                                                     'points': summary.get('num_points') if isinstance(summary, dict) else summary}


def tiles():
    with tempfile.TemporaryDirectory() as work:
        report = Path(work) / 'report.json'
        code, text = run(['3d-tiles-validator', '--tilesetFile', '3d_tiles/tileset.json', '--reportFile', str(report)])
        data = json.loads(report.read_text()) if report.exists() else {}
    results['3d_tiles/tileset.json'] = {'exit code': code, 'errors': data.get('numErrors'), 'warnings': data.get('numWarnings'),
                                        'issues': [f'{issue["type"]}: {issue["message"]}' for issue in data.get('issues', [])], 'output': text[-500:]}


def style():
    code, text = run(['gl-style-validate', 'style/countryinfo_capitals_style.json'])
    results['style/countryinfo_capitals_style.json'] = {'gl-style-validate exit code': code, 'output': text}


def stac():
    index = json.loads((SCHEMAS / 'index.json').read_text())
    registry = Registry().with_resources((url, Resource.from_contents(json.loads((SCHEMAS / name).read_text()))) for url, name in index.items())
    item = json.loads((geo / 'stac/oslo_elevation_item.json').read_text())
    errors = {}
    for url in ['https://schemas.stacspec.org/v1.1.0/item-spec/json-schema/item.json', *item['stac_extensions']]:
        schema = registry.contents(url)
        validator = jsonschema.validators.validator_for(schema)(schema, registry=registry)
        errors[url] = [f'{"/".join(map(str, error.absolute_path))}: {error.message}' for error in validator.iter_errors(item)]
    results['stac/oslo_elevation_item.json'] = {'schema errors': errors}


copc()
tiles()
style()
stac()
pdal_version = next(line for line in run(['pdal', '--version'])[1].splitlines() if line.startswith('pdal '))
(geo / 'expected_tools.json').write_text(json.dumps({'versions': {'pdal': pdal_version, 'node': run(['node', '--version'])[1]},
                                                     'results': results}, indent=1) + '\n')
print(json.dumps(results, indent=1))
