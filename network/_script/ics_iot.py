#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["scapy"]
# ///
# ICS and IoT protocols, frames by hand: MQTT 3.1.1 (CONNECT with jane/p4ssw0rd, SUBSCRIBE, PUBLISH QoS 1, retained,
# PING), CoAP (/.well-known/core, GET with Observe and a notification, POST), Modbus/TCP (read holding registers, write
# single register, write multiple coils, exception, read device identification), DNP3 (class 0 read, response with binary
# and analog inputs, direct operate CROB; link-layer CRCs), S7comm (COTP connect, setup communication, read DB1),
# BACnet/IP (Who-Is, I-Am, ReadProperty present-value). tshark protocols, key fields and expert errors in expected.json.
import json
import struct
import subprocess

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from pcaplib import CLIENT, CLIENT_MAC, SERVER, SERVER_MAC, pcap_dir, tcp_exchange, tshark_env, tshark_version, write

USER, PASSWORD = 'jane', 'p4ssw0rd'
written = {}


def save(name, packets, fields):
    write(name, packets)
    written[name] = fields


# --- MQTT 3.1.1


def varint(value):
    out = bytearray()
    while True:
        value, byte = divmod(value, 128)
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def mqtt(first, body=b''):
    return bytes([first]) + varint(len(body)) + body


def utf8(text):
    return struct.pack('>H', len(text)) + text.encode()


def mqtt_session():
    connect = utf8('MQTT') + bytes([4, 0xC2]) + struct.pack('>H', 60) + utf8('sensor-gw-1') + utf8(USER) + utf8(PASSWORD)
    return [(True, mqtt(0x10, connect)), (False, mqtt(0x20, b'\x00\x00')),
            (True, mqtt(0x82, struct.pack('>H', 1) + utf8('sensors/#') + b'\x01')), (False, mqtt(0x90, struct.pack('>H', 1) + b'\x01')),
            (False, mqtt(0x31, utf8('sensors/status') + b'online')),  # retained, QoS 0
            (True, mqtt(0x32, utf8('sensors/temperature') + struct.pack('>H', 2) + b'21.5')), (False, mqtt(0x40, struct.pack('>H', 2))),
            (True, mqtt(0xC0)), (False, mqtt(0xD0)), (True, mqtt(0xE0))]


# --- CoAP (RFC 7252)

CON, NON, ACK = 0, 1, 2
GET, POST, CHANGED, CONTENT = 0x01, 0x02, 0x44, 0x45
OBSERVE, URI_PATH, CONTENT_FORMAT = 6, 11, 12


def coap_nibble(value):
    if value < 13:
        return value, b''
    if value < 269:
        return 13, bytes([value - 13])
    return 14, struct.pack('>H', value - 269)


def coap(kind, code, message_id, token, options=(), payload=b''):
    out = bytes([0x40 | kind << 4 | len(token), code]) + struct.pack('>H', message_id) + token
    previous = 0
    for number, value in sorted(options, key=lambda item: item[0]):
        delta, delta_ext = coap_nibble(number - previous)
        length, length_ext = coap_nibble(len(value))
        out += bytes([delta << 4 | length]) + delta_ext + length_ext + value
        previous = number
    return out + (b'\xff' + payload if payload else b'')


def path(*segments):
    return [(URI_PATH, segment.encode()) for segment in segments]


def coap_session():
    core = b'</sensors/temp>;rt="temperature";obs,</actuators/led>;rt="switch"'
    return [(True, coap(CON, GET, 0x1301, b'\x01', path('.well-known', 'core'))),
            (False, coap(ACK, CONTENT, 0x1301, b'\x01', [(CONTENT_FORMAT, b'\x28')], core)),  # application/link-format
            (True, coap(CON, GET, 0x1302, b'\x02', [(OBSERVE, b'')] + path('sensors', 'temp'))),
            (False, coap(ACK, CONTENT, 0x1302, b'\x02', [(OBSERVE, b'\x0c'), (CONTENT_FORMAT, b'')], b'21.5')),
            (False, coap(NON, CONTENT, 0x2001, b'\x02', [(OBSERVE, b'\x0d'), (CONTENT_FORMAT, b'')], b'21.7')),
            (True, coap(CON, POST, 0x1303, b'\x03', path('actuators', 'led'), b'on')),
            (False, coap(ACK, CHANGED, 0x1303, b'\x03'))]


# --- Modbus/TCP


def modbus(transaction, pdu, unit=1):
    return struct.pack('>HHHB', transaction, 0, len(pdu) + 1, unit) + pdu


def modbus_session():
    registers = struct.pack('>10H', *range(100, 110))
    identification = b''.join(bytes([number, len(value)]) + value for number, value in enumerate((b'test-files', b'TF-PLC', b'1.0')))
    return [(True, modbus(1, struct.pack('>BHH', 3, 0, 10))), (False, modbus(1, bytes([3, len(registers)]) + registers)),
            (True, modbus(2, struct.pack('>BHH', 6, 1, 3))), (False, modbus(2, struct.pack('>BHH', 6, 1, 3))),
            (True, modbus(3, struct.pack('>BHHB', 15, 0, 10, 2) + b'\xcd\x01')), (False, modbus(3, struct.pack('>BHH', 15, 0, 10))),
            (True, modbus(4, struct.pack('>BHH', 3, 0x1000, 1))), (False, modbus(4, bytes([0x83, 0x02]))),  # illegal data address
            (True, modbus(5, bytes([0x2B, 0x0E, 0x01, 0x00]))), (False, modbus(5, bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 3]) + identification))]


# --- DNP3 over TCP 20000


def crc_dnp(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack('<H', ~crc & 0xFFFF)


def dnp3(control, destination, source, user_data):
    header = b'\x05\x64' + bytes([5 + len(user_data), control]) + struct.pack('<HH', destination, source)
    blocks = b''.join(user_data[i:i + 16] + crc_dnp(user_data[i:i + 16]) for i in range(0, len(user_data), 16))
    return header + crc_dnp(header) + blocks


MASTER, OUTSTATION = 1, 10


def dnp3_request(sequence, application):
    return dnp3(0xC4, OUTSTATION, MASTER, bytes([0xC0 | sequence]) + application)


def dnp3_response(sequence, application):
    return dnp3(0x44, MASTER, OUTSTATION, bytes([0xC0 | sequence]) + application)


def dnp3_session():
    read_class0 = bytes([0xC0, 0x01, 60, 1, 0x06])
    binary_inputs = bytes([1, 2, 0x00, 0, 3]) + bytes([0x81, 0x01, 0x81, 0x01])  # g1v2, start-stop 0-3, flags
    analog_inputs = bytes([30, 2, 0x00, 0, 1]) + struct.pack('<BhBh', 0x01, 215, 0x01, -40)  # g30v2 16-bit with flag
    response = bytes([0xC0, 0x81, 0x00, 0x00]) + binary_inputs + analog_inputs
    crob = struct.pack('<BBIIB', 0x03, 1, 100, 0, 0)  # LATCH_ON, count 1, on 100 ms
    operate = bytes([0xC1, 0x05, 12, 1, 0x28]) + struct.pack('<HH', 1, 0) + crob
    operate_response = bytes([0xC1, 0x81, 0x00, 0x00, 12, 1, 0x28]) + struct.pack('<HH', 1, 0) + crob
    return [(True, dnp3_request(0, read_class0)), (False, dnp3_response(0, response)),
            (True, dnp3_request(1, operate)), (False, dnp3_response(1, operate_response))]


# --- S7comm over ISO-on-TCP 102


def tpkt(payload):
    return struct.pack('>BBH', 3, 0, len(payload) + 4) + payload


def cotp_connect(code):
    params = bytes([0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01, 0x02, 0xC0, 1, 0x0A])
    body = bytes([code]) + struct.pack('>HHB', 0x0000 if code == 0xE0 else 0x0001, 0x0001 if code == 0xE0 else 0x0044, 0) + params
    return tpkt(bytes([len(body)]) + body)


def s7(rosctr, reference, parameters, data=b''):
    header = struct.pack('>BBHHHH', 0x32, rosctr, 0, reference, len(parameters), len(data)) + (b'\x00\x00' if rosctr == 3 else b'')
    return tpkt(b'\x02\xf0\x80' + header + parameters + data)


def s7_session():
    setup = struct.pack('>BBHHH', 0xF0, 0, 1, 1, 480)
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack('>HHB', 4, 1, 0x84) + b'\x00\x00\x00'  # 4 bytes of DB1 from byte 0
    return [(True, cotp_connect(0xE0)), (False, cotp_connect(0xD0)),
            (True, s7(1, 1, setup)), (False, s7(3, 1, setup)),
            (True, s7(1, 2, bytes([0x04, 1]) + item)), (False, s7(3, 2, bytes([0x04, 1]), bytes([0xFF, 0x04]) + struct.pack('>H', 32) + b'\x00\x2a\x00\x15'))]


# --- BACnet/IP, UDP 47808


def bvlc(function, npdu):
    return struct.pack('>BBH', 0x81, function, len(npdu) + 4) + npdu


def bacnet_packets():
    device = struct.pack('>I', 8 << 22 | 1234)
    analog_input_1 = struct.pack('>I', 0 << 22 | 1)
    who_is = bvlc(0x0B, b'\x01\x00' + b'\x10\x08')
    i_am = bvlc(0x0B, b'\x01\x00' + b'\x10\x00' + b'\xc4' + device + b'\x22\x05\xc4' + b'\x91\x00' + b'\x21\x07')
    read = bvlc(0x0A, b'\x01\x04' + b'\x00\x05\x01\x0c' + b'\x0c' + analog_input_1 + b'\x19\x55')  # expecting reply
    ack = bvlc(0x0A, b'\x01\x00' + b'\x30\x01\x0c' + b'\x0c' + analog_input_1 + b'\x19\x55' + b'\x3e\x44' + struct.pack('>f', 21.5) + b'\x3f')
    client = Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / UDP(sport=47808, dport=47808)
    server = Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT) / UDP(sport=47808, dport=47808)
    broadcast = Ether(src=CLIENT_MAC, dst='ff:ff:ff:ff:ff:ff') / IP(src=CLIENT, dst='192.0.2.255') / UDP(sport=47808, dport=47808)
    server_broadcast = Ether(src=SERVER_MAC, dst='ff:ff:ff:ff:ff:ff') / IP(src=SERVER, dst='198.51.100.255') / UDP(sport=47808, dport=47808)
    return [broadcast / who_is, server_broadcast / i_am, client / read, server / ack]


def coap_packets():
    client = Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / UDP(sport=50683, dport=5683)
    server = Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT) / UDP(sport=5683, dport=50683)
    return [(client if from_client else server) / data for from_client, data in coap_session()]


def dissect(path, fields):
    env = tshark_env()
    protocols = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-e', '_ws.col.protocol'], capture_output=True, text=True, check=True, env=env)
    names = [line for line in protocols.stdout.splitlines() if line]
    values = subprocess.run(['tshark', '-n', '-r', str(path), '-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,', *[x for f in fields for x in ('-e', f)]],
                            capture_output=True, text=True, check=True, env=env)
    seen = {field: [] for field in fields}
    for line in values.stdout.splitlines():
        for field, value in zip(fields, line.split('\t')):
            if value:
                seen[field].append(value)
    expert = subprocess.run(['tshark', '-n', '-r', str(path), '-q', '-z', 'expert,error'], capture_output=True, text=True, check=True, env=env)
    errors = [' '.join(line.split()) for line in expert.stdout.splitlines() if line.split()[:1] and line.split()[0].isdigit()]
    return {'protocols': {name: names.count(name) for name in sorted(set(names))}, 'fields': seen, 'expert errors': errors}


if __name__ == '__main__':
    save('mqtt_connect_subscribe_publish.pcap', tcp_exchange(CLIENT, SERVER, 41883, 1883, mqtt_session()),
         ['mqtt.msgtype', 'mqtt.username', 'mqtt.passwd', 'mqtt.topic', 'mqtt.msg'])
    save('coap_discovery_observe_post.pcap', coap_packets(), ['coap.code', 'coap.opt.uri_path', 'coap.opt.observe', 'coap.payload'])
    save('modbus_tcp_read_write_exception_device_id.pcap', tcp_exchange(CLIENT, SERVER, 41502, 502, modbus_session()),
         ['modbus.func_code', 'modbus.exception_code', 'modbus.object_str_value'])
    save('dnp3_read_class0_direct_operate.pcap', tcp_exchange(CLIENT, SERVER, 41200, 20000, dnp3_session()),
         ['dnp3.al.func', 'dnp3.al.obj', 'dnp3.al.ana.int', 'dnp3.ctl.prifunc'])
    save('s7comm_setup_read_db1.pcap', tcp_exchange(CLIENT, SERVER, 41102, 102, s7_session()),
         ['cotp.type', 's7comm.header.rosctr', 's7comm.param.func', 's7comm.resp.data'])
    save('bacnet_whois_iam_readproperty.pcap', bacnet_packets(), ['bacapp.type', 'bacapp.unconfirmed_service', 'bacapp.confirmed_service', 'bacapp.present_value.real'])
    version = tshark_version()
    if version:
        expected_path = pcap_dir / 'expected.json'
        expected = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        for name, fields in written.items():
            expected[name] = {version: dissect(pcap_dir / name, fields)}
        expected_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + '\n')
        for name in written:
            print(name, json.dumps(expected[name][version])[:700])
