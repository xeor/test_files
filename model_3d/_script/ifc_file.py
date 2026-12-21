#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["ifcopenshell", "pytest"]
# ///
# IFC4 building with one storey, a wall and a slab, written by IfcOpenShell. Fixed header time and GlobalIds derived from entity order,
# so output is stable. Writes ifc/building.ifc and ifc/expected.json (IfcOpenShell schema and EXPRESS rule validation).
import json
import uuid
from pathlib import Path

import ifcopenshell
import ifcopenshell.api.aggregate
import ifcopenshell.api.context
import ifcopenshell.api.geometry
import ifcopenshell.api.project
import ifcopenshell.api.root
import ifcopenshell.api.spatial
import ifcopenshell.api.unit
import ifcopenshell.guid
import ifcopenshell.validate

NAMESPACE = uuid.UUID('6f1c2a3e-0d1b-4c39-9a51-746573746669')


def build():
    model = ifcopenshell.api.project.create_file(version='IFC4')
    project = ifcopenshell.api.root.create_entity(model, ifc_class='IfcProject', name='test_files')
    ifcopenshell.api.unit.assign_unit(model, length={'is_metric': True, 'raw': 'METERS'})
    context = ifcopenshell.api.context.add_context(model, context_type='Model')
    body = ifcopenshell.api.context.add_context(model, context_type='Model', context_identifier='Body', target_view='MODEL_VIEW', parent=context)
    site = ifcopenshell.api.root.create_entity(model, ifc_class='IfcSite', name='Oslo')
    building = ifcopenshell.api.root.create_entity(model, ifc_class='IfcBuilding', name='Test Building')
    storey = ifcopenshell.api.root.create_entity(model, ifc_class='IfcBuildingStorey', name='Ground Floor')
    ifcopenshell.api.aggregate.assign_object(model, relating_object=project, products=[site])
    ifcopenshell.api.aggregate.assign_object(model, relating_object=site, products=[building])
    ifcopenshell.api.aggregate.assign_object(model, relating_object=building, products=[storey])
    wall = ifcopenshell.api.root.create_entity(model, ifc_class='IfcWall', name='Wall 5 m')
    slab = ifcopenshell.api.root.create_entity(model, ifc_class='IfcSlab', name='Slab 5x4 m')
    ifcopenshell.api.spatial.assign_container(model, relating_structure=storey, products=[wall, slab])
    for product, representation in (
            (wall, ifcopenshell.api.geometry.add_wall_representation(model, context=body, length=5.0, height=3.0, thickness=0.2)),
            (slab, ifcopenshell.api.geometry.add_slab_representation(model, context=body, depth=0.2,
                                                                      polyline=[(0.0, 0.0), (5.0, 0.0), (5.0, 4.0), (0.0, 4.0)]))):
        ifcopenshell.api.geometry.edit_object_placement(model, product=product)
        ifcopenshell.api.geometry.assign_representation(model, product=product, representation=representation)
    for index, entity in enumerate(sorted(model.by_type('IfcRoot'), key=lambda entity: entity.id())):
        entity.GlobalId = ifcopenshell.guid.compress(uuid.uuid5(NAMESPACE, f'{index} {entity.is_a()}').hex)
    model.header.file_name.name = 'building.ifc'
    model.header.file_name.time_stamp = '2025-01-01T00:00:00'
    return model


def validate(model):
    logger = ifcopenshell.validate.json_logger()
    ifcopenshell.validate.validate(model, logger, express_rules=True)
    return {'schema': model.schema, 'entities': len(list(model)), 'products': sorted(entity.is_a() for entity in model.by_type('IfcProduct')),
            'issues': [statement.get('message', str(statement)) for statement in logger.statements]}


if __name__ == '__main__':
    out = Path(__file__).resolve().parent.parent / 'ifc'
    out.mkdir(exist_ok=True)
    build().write(str(out / 'building.ifc'))
    result = {'validator': f'ifcopenshell.validate {ifcopenshell.version}'} | validate(ifcopenshell.open(str(out / 'building.ifc')))
    (out / 'expected.json').write_text(json.dumps(result, indent=1) + '\n')
    print(json.dumps(result, indent=1))
