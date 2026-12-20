#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# Bluetooth LE and USB captures, by hand:
# - ble_scan_connect_gatt.btsnoop: btsnoop HCI log (H4, as Android's btsnoop_hci.log): LE scan, advertising report from
#   TF-Sensor (Environmental Sensing 0x181A), LE connection, ATT MTU exchange, primary service and characteristic discovery,
#   Temperature (0x2A6E) read 21.50 C, notifications enabled through the CCCD, one notification, disconnect.
# - usb_hid_keyboard_keystrokes.pcap: usbmon (link type 220): GET_DESCRIPTOR device and configuration (boot keyboard), then
#   GET_DESCRIPTOR HID report, interrupt IN boot reports typing "Jane<Tab>p4ssw0rd<Enter>" (key down and key up reports).
# tshark results in expected.json when Wireshark is installed.
import json
import struct
import subprocess
from datetime import UTC, datetime

from pcaplib import pcap, pcap_dir, tshark_env, tshark_version

START_NS = int(datetime(2013, 6, 24, 12, 0, tzinfo=UTC).timestamp()) * 1_000_000_000

# --- btsnoop

BTSNOOP_EPOCH_DELTA = 0x00DCDDB30F2F8000  # microseconds from 0000-01-01 to 1970-01-01
H4_COMMAND, H4_ACL, H4_EVENT = 1, 2, 4
SENSOR = bytes.fromhex('c0ffee000a01')[::-1]  # random static address C0:FF:EE:00:0A:01, little-endian on air
HANDLE = 0x0040


def btsnoop(records):
    data = b'btsnoop\0' + struct.pack('>II', 1, 1002)  # version 1, HCI UART (H4)
    for number, (received, packet) in enumerate(records):
        command_or_event = packet[0] in (H4_COMMAND, H4_EVENT)
        flags = (1 if received else 0) | (2 if command_or_event else 0)
        timestamp = BTSNOOP_EPOCH_DELTA + START_NS // 1000 + number * 10_000
        data += struct.pack('>IIIIQ', len(packet), len(packet), flags, 0, timestamp) + packet
    return data


def command(ogf, ocf, parameters=b''):
    return bytes([H4_COMMAND]) + struct.pack('<HB', ogf << 10 | ocf, len(parameters)) + parameters


def event(code, parameters):
    return bytes([H4_EVENT, code, len(parameters)]) + parameters


def command_complete(ogf, ocf, result=b'\x00'):
    return event(0x0E, struct.pack('<BH', 1, ogf << 10 | ocf) + result)


def command_status(ogf, ocf):
    return event(0x0F, struct.pack('<BBH', 0, 1, ogf << 10 | ocf))


def ad(kind, value):
    return bytes([len(value) + 1, kind]) + value


def acl(att):
    l2cap = struct.pack('<HH', len(att), 0x0004) + att
    return bytes([H4_ACL]) + struct.pack('<HH', HANDLE | 0x2000, len(l2cap)) + l2cap


def ble_records():
    LE = 0x08
    advertising = ad(0x01, b'\x06') + ad(0x09, b'TF-Sensor') + ad(0x03, struct.pack('<H', 0x181A)) + ad(0xFF, struct.pack('<H', 0xFFFF) + b'test-files')
    report = struct.pack('<BBBB', 0x02, 1, 0x00, 0x01) + SENSOR + bytes([len(advertising)]) + advertising + struct.pack('<b', -52)
    connection = struct.pack('<BBHBB', 0x01, 0x00, HANDLE, 0x00, 0x01) + SENSOR + struct.pack('<HHHB', 24, 0, 400, 0)
    records = [
        (False, command(LE, 0x000B, struct.pack('<BHHBB', 1, 0x0010, 0x0010, 0, 0))), (True, command_complete(LE, 0x000B)),  # active scan
        (False, command(LE, 0x000C, b'\x01\x01')), (True, command_complete(LE, 0x000C)),
        (True, event(0x3E, report)),
        (False, command(LE, 0x000C, b'\x00\x00')), (True, command_complete(LE, 0x000C)),
        (False, command(LE, 0x000D, struct.pack('<HHBB', 0x0060, 0x0030, 0, 0x01) + SENSOR + struct.pack('<BHHHHHH', 0, 24, 40, 0, 400, 0, 0))),
        (True, command_status(LE, 0x000D)), (True, event(0x3E, connection)),
        (False, acl(struct.pack('<BH', 0x02, 247))), (True, acl(struct.pack('<BH', 0x03, 247))),  # Exchange MTU
        (False, acl(struct.pack('<BHHH', 0x10, 0x0001, 0xFFFF, 0x2800))),  # Read By Group Type: primary services
        (True, acl(struct.pack('<BB', 0x11, 6) + struct.pack('<HHH', 0x0001, 0x0007, 0x1800) + struct.pack('<HHH', 0x0008, 0x000F, 0x181A))),
        (False, acl(struct.pack('<BHHH', 0x08, 0x0008, 0x000F, 0x2803))),  # Read By Type: characteristics
        (True, acl(struct.pack('<BB', 0x09, 7) + struct.pack('<HBHH', 0x0009, 0x12, 0x000A, 0x2A6E))),  # read + notify, Temperature
        (False, acl(struct.pack('<BH', 0x0A, 0x000A))), (True, acl(struct.pack('<Bh', 0x0B, 2150))),  # 21.50 C
        (False, acl(struct.pack('<BHH', 0x12, 0x000B, 0x0001))), (True, acl(b'\x13')),  # CCCD: notifications on
        (True, acl(struct.pack('<BHh', 0x1B, 0x000A, 2160))),
        (False, command(0x01, 0x0006, struct.pack('<HB', HANDLE, 0x13))), (True, command_status(0x01, 0x0006)),
        (True, event(0x05, struct.pack('<BHB', 0, HANDLE, 0x16))),
    ]
    return records


# --- usbmon (LINKTYPE_USB_LINUX_MMAPPED, 64-byte header)

EINPROGRESS = -115
KEYS = {'a': 0x04, 'd': 0x07, 'e': 0x08, 'j': 0x0D, 'n': 0x11, 'p': 0x13, 'r': 0x15, 's': 0x16, 'w': 0x1A, '0': 0x27, '4': 0x21, '\t': 0x2B, '\n': 0x28}


def usbmon(urb_id, kind, xfer, endpoint, ns, status, length, data=b'', setup=None):
    seconds, rest = divmod(ns, 1_000_000_000)
    flag_setup = 0 if setup else ord('-')
    flag_data = 0 if data else (ord('<') if kind == 'S' and endpoint & 0x80 else ord('>'))
    header = struct.pack('<QBBBBHbbqiiII', urb_id, ord(kind), xfer, endpoint, 3, 1, flag_setup, flag_data, seconds, rest // 1000, status, length, len(data))
    header += (setup or bytes(8)) + struct.pack('<iiII', 10 if xfer == 1 else 0, 0, 0x200 if kind == 'S' else 0, 0)
    return header + data


DEVICE = struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x0200, 0, 0, 0, 8, 0x1209, 0x0001, 0x0100, 1, 2, 0, 1)  # pid.codes test VID 0x1209
INTERFACE = struct.pack('<BBBBBBBBB', 9, 4, 0, 0, 1, 3, 1, 1, 0)  # HID, boot, keyboard
HID = struct.pack('<BBHBBBH', 9, 0x21, 0x0111, 0, 1, 0x22, 63)  # report descriptor length, checked below
ENDPOINT = struct.pack('<BBBBHB', 7, 5, 0x81, 3, 8, 10)
REPORT_DESCRIPTOR = bytes.fromhex(  # HID 1.11 appendix B.1, boot keyboard
    '05010906a101050719e029e71500250175019508810295017508810195057501050819012905910295017503910195067508150025650507190029658100c0')
CONFIGURATION = struct.pack('<BBHBBBBB', 9, 2, 9 + len(INTERFACE) + len(HID) + len(ENDPOINT), 1, 1, 0, 0xA0, 50) + INTERFACE + HID + ENDPOINT


def usb_records():
    records, ns, urb = [], START_NS, 0xFFFF_8800_0000_0000

    def transfer(xfer, endpoint, length, data, setup=None):
        nonlocal ns, urb
        urb += 0x100
        records.append((ns, usbmon(urb, 'S', xfer, endpoint, ns, EINPROGRESS, length, b'', setup)))
        ns += 1_000_000
        records.append((ns, usbmon(urb, 'C', xfer, endpoint, ns, 0, len(data), data)))
        ns += 7_000_000

    transfer(2, 0x80, 18, DEVICE, struct.pack('<BBHHH', 0x80, 6, 0x0100, 0, 18))  # GET_DESCRIPTOR device
    transfer(2, 0x80, len(CONFIGURATION), CONFIGURATION, struct.pack('<BBHHH', 0x80, 6, 0x0200, 0, len(CONFIGURATION)))
    assert len(REPORT_DESCRIPTOR) == 63
    transfer(2, 0x80, len(REPORT_DESCRIPTOR), REPORT_DESCRIPTOR, struct.pack('<BBHHH', 0x81, 6, 0x2200, 0, len(REPORT_DESCRIPTOR)))  # HID report descriptor
    for char in 'Jane\tp4ssw0rd\n':
        modifier = 0x02 if char.isupper() else 0  # left shift
        transfer(1, 0x81, 8, struct.pack('<BB6B', modifier, 0, KEYS[char.lower()], 0, 0, 0, 0, 0))
        transfer(1, 0x81, 8, bytes(8))
    return records


def dissect(path, extra, fields):
    env = tshark_env()
    run = lambda *args: subprocess.run(['tshark', '-n', '-r', str(path), *extra, *args], capture_output=True, text=True, check=True, env=env).stdout  # noqa: E731
    names = [line for line in run('-T', 'fields', '-e', '_ws.col.protocol').splitlines() if line]
    seen = {field: [] for field in fields}
    for line in run('-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,', *[x for f in fields for x in ('-e', f)]).splitlines():
        for field, value in zip(fields, line.split('\t')):
            if value:
                seen[field].append(value)
    errors = [' '.join(line.split()) for line in run('-q', '-z', 'expert,error').splitlines() if line.split()[:1] and line.split()[0].isdigit()]
    return {'protocols': {name: names.count(name) for name in sorted(set(names))}, 'fields': seen, 'expert errors': errors}


if __name__ == '__main__':
    (pcap_dir / 'ble_scan_connect_gatt.btsnoop').write_bytes(btsnoop(ble_records()))
    (pcap_dir / 'usb_hid_keyboard_keystrokes.pcap').write_bytes(pcap(usb_records(), linktype=220))
    version = tshark_version()
    if version:
        expected_path = pcap_dir / 'expected.json'
        expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        expected['ble_scan_connect_gatt.btsnoop'] = {version: dissect(pcap_dir / 'ble_scan_connect_gatt.btsnoop', [], [
            'bthci_cmd.opcode', 'bthci_evt.code', 'btcommon.eir_ad.entry.device_name', 'btcommon.eir_ad.entry.uuid_16', 'btatt.opcode', 'btatt.uuid16',
            'btatt.temperature'])}
        expected['usb_hid_keyboard_keystrokes.pcap'] = {'typed': 'Jane<Tab>p4ssw0rd<Enter>', version: dissect(pcap_dir / 'usb_hid_keyboard_keystrokes.pcap', [], [
            'usb.bInterfaceProtocol', 'usbhid.data'])}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
        for name in ('ble_scan_connect_gatt.btsnoop', 'usb_hid_keyboard_keystrokes.pcap'):
            print(name, json.dumps(expected[name][version])[:900])
