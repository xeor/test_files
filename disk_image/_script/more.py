#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["pycdlib"]
# ///
# More VM disk formats of gpt_disk_fat12_partition.img (qemu-img), OVA, raw .img.xz, ISO with El Torito and UDF,
# and partition table / FAT edge cases patched from the images disk_image.py writes.
import hashlib
import io
import lzma
import random
import struct
import subprocess
import tarfile
import time
import zlib
from pathlib import Path

import pycdlib

out = Path(__file__).resolve().parent.parent
repo = out.parent
SECTOR = 512
MTIME = 1372032000
# pycdlib stamps the current time and random ids into descriptors and records.
random.seed(0)
time.time = lambda: float(MTIME)
fat = (out / 'fat12_128KiB.img').read_bytes()
gpt = (out / 'gpt_disk_fat12_partition.img').read_bytes()
mbr = (out / 'mbr_disk_fat12_partition.img').read_bytes()
lorem = {n: (repo / 'archive_compressed' / '_sourcefiles' / n).read_bytes() for n in ('lorem1.txt', 'lorem2.txt')}
edge = out / 'edge_case'
edge.mkdir(exist_ok=True)


def vm_formats():
    src = out / 'gpt_disk_fat12_partition.img'
    for fmt, name, options in [('vhdx', 'gpt_disk_fat12_partition.vhdx', ['-o', 'subformat=dynamic']),
                               ('vdi', 'gpt_disk_fat12_partition.vdi', ['-o', 'static=off']),
                               ('vpc', 'gpt_disk_fat12_partition_dynamic.vhd', ['-o', 'subformat=dynamic']),
                               ('vmdk', 'gpt_disk_fat12_partition_monolithic_sparse.vmdk', ['-o', 'subformat=monolithicSparse'])]:
        target = out / name
        target.unlink(missing_ok=True)
        subprocess.run(['qemu-img', 'convert', '-q', '-f', 'raw', '-O', fmt, *options, str(src), str(target)], check=True)
    (out / 'gpt_disk_fat12_partition.img.xz').write_bytes(lzma.compress(gpt, check=lzma.CHECK_CRC64))

    vmdk = (out / 'gpt_disk_fat12_partition.vmdk').read_bytes()
    ovf = f'''<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData">
  <References><File ovf:id="file1" ovf:href="disk1.vmdk" ovf:size="{len(vmdk)}"/></References>
  <DiskSection><Info>Virtual disks</Info>
    <Disk ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:capacity="{len(gpt)}" ovf:capacityAllocationUnits="byte"
      ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/></DiskSection>
  <NetworkSection><Info>Networks</Info><Network ovf:name="nat"><Description>NAT</Description></Network></NetworkSection>
  <VirtualSystem ovf:id="test-files">
    <Info>Test Files VM</Info>
    <OperatingSystemSection ovf:id="1"><Info>OS</Info></OperatingSystemSection>
    <VirtualHardwareSection><Info>Hardware</Info>
      <System><vssd:ElementName>Virtual Hardware Family</vssd:ElementName><vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>test-files</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-13</vssd:VirtualSystemType></System>
      <Item><rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits><rasd:ElementName>1 CPU</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>1</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ElementName>64 MB</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>64</rasd:VirtualQuantity></Item>
      <Item><rasd:Address>0</rasd:Address><rasd:ElementName>SCSI</rasd:ElementName><rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>lsilogic</rasd:ResourceSubType><rasd:ResourceType>6</rasd:ResourceType></Item>
      <Item><rasd:AddressOnParent>0</rasd:AddressOnParent><rasd:ElementName>Disk</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource><rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent><rasd:ResourceType>17</rasd:ResourceType></Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
'''.encode()
    manifest = (f'SHA256(test-files.ovf)= {hashlib.sha256(ovf).hexdigest()}\n'
                f'SHA256(disk1.vmdk)= {hashlib.sha256(vmdk).hexdigest()}\n').encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in (('test-files.ovf', ovf), ('test-files.mf', manifest), ('disk1.vmdk', vmdk)):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), MTIME, 0o644
            tar.addfile(info, io.BytesIO(data))
    (out / 'test-files.ova').write_bytes(buf.getvalue())


def iso():
    def build(path, **new):
        doc = pycdlib.PyCdlib()
        doc.new(vol_ident='TESTFILES', **new)
        joliet = new.get('joliet')
        doc.add_directory('/DIR', **({'joliet_path': '/dir'} if joliet else {}), **({'udf_path': '/dir'} if 'udf' in new else {}))
        for name, iso_name, data in (('lorem1.txt', '/LOREM1.TXT;1', lorem['lorem1.txt']),
                                     ('dir/lorem2.txt', '/DIR/LOREM2.TXT;1', lorem['lorem2.txt'])):
            kwargs = {}
            if joliet:
                kwargs['joliet_path'] = '/' + name
            if 'udf' in new:
                kwargs['udf_path'] = '/' + name
            doc.add_fp(io.BytesIO(data), len(data), iso_name, **kwargs)
        return doc

    doc = build(out / 'eltorito.iso', joliet=3)
    boot = b'\xfa\xf4' + b'\0' * 508 + b'\x55\xaa' + b'\0' * 1536  # cli; hlt
    doc.add_fp(io.BytesIO(boot), len(boot), '/BOOT.IMG;1', joliet_path='/boot.img')
    doc.add_eltorito('/BOOT.IMG;1', bootcatfile='/BOOT.CAT;1', joliet_bootcatfile='/boot.cat', media_name='noemul',
                     boot_load_size=4)
    fixed(doc, out / 'iso9660_eltorito_no_emulation_boot.iso')
    fixed(build(None, udf='2.60', joliet=3), out / 'iso9660_udf_2.60_bridge.iso')


def fixed(doc, path):
    buf = io.BytesIO()
    doc.write_fp(buf)
    doc.close()
    path.write_bytes(buf.getvalue())


def fat_deleted_file():
    # Root entry with 0xE5 marker, its cluster free in the FAT, data still in cluster 5 (sector 10).
    data = bytearray(fat)
    root = 3 * SECTOR
    secret = b'This file was deleted. The data is still in cluster 5.\n'
    entry = struct.pack('<11sBBBHHHHHHHI', b'\xe5ECRET  TXT', 0x20, 0x18, 0, 0, 0x42D8, 0x42D8, 0, 0, 0x42D8, 5, len(secret))
    data[root + 3 * 32:root + 4 * 32] = entry
    data[10 * SECTOR:10 * SECTOR + len(secret)] = secret
    (edge / 'fat12_deleted_file_recoverable.img').write_bytes(bytes(data))


def gpt_header_crc_ok(header):
    h = bytearray(header[:92])
    stored = struct.unpack_from('<I', h, 16)[0]
    h[16:20] = b'\0\0\0\0'
    return zlib.crc32(h) == stored


def partition_tables():
    total = len(gpt) // SECTOR
    backup = bytearray(gpt)
    backup[(total - 1) * SECTOR + 16] ^= 0xFF
    assert not gpt_header_crc_ok(backup[(total - 1) * SECTOR:])
    (edge / 'gpt_backup_header_bad_crc.img').write_bytes(bytes(backup))

    primary = bytearray(gpt)
    primary[SECTOR + 16] ^= 0xFF
    (edge / 'gpt_primary_header_bad_crc_backup_ok.img').write_bytes(bytes(primary))

    entries = bytearray(gpt)
    entries[2 * SECTOR + 32] ^= 0xFF  # first LBA of partition 1: entry array CRC no longer matches
    (edge / 'gpt_partition_entries_bad_crc.img').write_bytes(bytes(entries))

    hybrid = bytearray(gpt)
    part_start, part_sectors = 40, len(fat) // SECTOR
    hybrid[446:478] = (struct.pack('<B3sB3sII', 0, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1, part_start - 1) +
                       struct.pack('<B3sB3sII', 0x80, b'\xfe\xff\xff', 0x01, b'\xfe\xff\xff', part_start, part_sectors))
    (edge / 'gpt_hybrid_mbr.img').write_bytes(bytes(hybrid))

    mismatch = bytearray(gpt)
    mismatch[446:462] = struct.pack('<B3sB3sII', 0, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1, 100)
    (edge / 'gpt_protective_mbr_size_mismatch.img').write_bytes(bytes(mismatch))

    overlap = bytearray(mbr)
    start = 8
    overlap[462:478] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x83, b'\xfe\xff\xff', start + 16, 64)
    (edge / 'mbr_overlapping_partitions.img').write_bytes(bytes(overlap))

    beyond = bytearray(mbr)
    beyond[462:478] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x83, b'\xfe\xff\xff', 1 << 20, 1 << 20)
    (edge / 'mbr_partition_beyond_disk_end.img').write_bytes(bytes(beyond))

    # Extended partition whose EBR links back to itself: naive walkers never stop.
    loop = bytearray(mbr) + bytearray(SECTOR * 8)
    ext_lba = len(mbr) // SECTOR
    loop[462:478] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x05, b'\xfe\xff\xff', ext_lba, 8)
    ebr = bytearray(SECTOR)
    ebr[446:462] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x83, b'\xfe\xff\xff', 1, 4)
    ebr[462:478] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 0x05, b'\xfe\xff\xff', 0, 8)
    ebr[510:512] = b'\x55\xaa'
    loop[ext_lba * SECTOR:(ext_lba + 1) * SECTOR] = ebr
    (edge / 'mbr_extended_partition_ebr_loop.img').write_bytes(bytes(loop))


def main():
    vm_formats()
    iso()
    fat_deleted_file()
    partition_tables()


if __name__ == '__main__':
    main()
