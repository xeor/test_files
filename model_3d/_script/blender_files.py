# Runs inside Blender: blender -b --factory-startup --python-exit-code 1 --python blender_files.py -- OUTDIR
#   OUTDIR/skinned_animated.glb    cylinder skinned to a 2-bone armature, 24-frame bend animation
#   OUTDIR/autorun_script.blend    registered text block (use_module) that prints a marker when auto-run is allowed
import math
import sys
from pathlib import Path

import bpy

out = Path(sys.argv[sys.argv.index('--') + 1])
MARKER = 'test_files: .blend auto-run script executed'


def empty_scene():
    bpy.ops.wm.read_factory_settings(use_empty=True)


def export_glb(name, **options):
    bpy.ops.export_scene.gltf(filepath=str(out / name), export_format='GLB', **options)


def skinned_animated():
    empty_scene()
    bpy.ops.mesh.primitive_cylinder_add(vertices=16, radius=0.2, depth=2.0, location=(0, 0, 1))
    bpy.ops.object.mode_set(mode='EDIT')
    bpy.ops.mesh.subdivide(number_cuts=8)
    bpy.ops.object.mode_set(mode='OBJECT')
    body = bpy.context.active_object
    body.name = 'body'
    bpy.ops.object.armature_add(location=(0, 0, 0))
    armature = bpy.context.active_object
    armature.name = 'armature'
    bpy.ops.object.mode_set(mode='EDIT')
    lower = armature.data.edit_bones[0]
    lower.name, lower.head, lower.tail = 'lower', (0, 0, 0), (0, 0, 1)
    upper = armature.data.edit_bones.new('upper')
    upper.head, upper.tail, upper.parent, upper.use_connect = (0, 0, 1), (0, 0, 2), lower, True
    bpy.ops.object.mode_set(mode='OBJECT')
    groups = {name: body.vertex_groups.new(name=name) for name in ('lower', 'upper')}
    for vertex in body.data.vertices:
        upper_weight = min(max(vertex.co.z * 0.5 + 0.5, 0.0), 1.0)
        groups['upper'].add([vertex.index], upper_weight, 'REPLACE')
        groups['lower'].add([vertex.index], 1.0 - upper_weight, 'REPLACE')
    body.parent = armature
    body.location = (0, 0, 1)
    body.modifiers.new('armature', 'ARMATURE').object = armature
    scene = bpy.context.scene
    scene.frame_start, scene.frame_end = 1, 24
    bone = armature.pose.bones['upper']
    bone.rotation_mode = 'XYZ'
    for frame, angle in ((1, 0.0), (12, 60.0), (24, 0.0)):
        bone.rotation_euler = (math.radians(angle), 0.0, 0.0)
        bone.keyframe_insert('rotation_euler', frame=frame)
    export_glb('skinned_animated.glb', export_skins=True, export_animations=True)


def autorun_blend():
    empty_scene()
    text = bpy.data.texts.new('autorun.py')
    text.write(f'print({MARKER!r})\n')
    text.use_module = True
    bpy.ops.wm.save_as_mainfile(filepath=str(out / 'autorun_script.blend'), compress=False)


out.mkdir(parents=True, exist_ok=True)
skinned_animated()
autorun_blend()
