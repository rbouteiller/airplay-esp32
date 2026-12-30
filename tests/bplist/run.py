#!/usr/bin/env python3
"""Check real AirPlay /info plists with an independent Unicode decoder.

Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/bplist/run.py
"""

import os
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

VALID_NAMES = (
    "", "AirPlay ESP32", "A" * 64, "Café", "客厅音箱", "Привет",
    "Room 🎵", "🎵" * 16, "音" * 16,
    "\u007f\u0080\u07ff\u0800\ud7ff\ue000\uffff\U00010000\U0010ffff",
)
INVALID_NAMES = (
    "80", "bf", "c0af", "c1bf", "c2", "c241", "c2ff",
    "e0", "e0a0", "e080af", "e1a041", "eda080", "edbfbf",
    "f0", "f090", "f09080", "f08080af", "f1908041", "f4908080",
    "f5808080", "f888808080", "fe", "ff",
)

with tempfile.TemporaryDirectory(prefix="bplist-tests-") as temporary:
    build = Path(temporary)
    # The unrelated SETUP builder calls this stream-mode classifier. The
    # /info builder itself has no platform dependencies and is compiled intact.
    (build / "audio_stream.h").write_text(
        "#include <stdbool.h>\n"
        "typedef int audio_stream_type_t;\n"
        "static inline bool audio_stream_uses_buffer(audio_stream_type_t type) {\n"
        "  return type == 103;\n"
        "}\n"
    )
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(build), "-I", str(ROOT / "main/plist"),
        str(HERE / "test.c"), str(ROOT / "main/plist/bplist_builder.c"),
        str(ROOT / "main/plist/bplist_parser.c"),
        "-o", str(build / "test"),
    ]
    print("Binary plist Unicode and capacity tests", flush=True)
    subprocess.run(command, check=True)
    for name in VALID_NAMES:
        result = subprocess.run(
            [str(build / "test"), name.encode("utf-8").hex()],
            check=True, stdout=subprocess.PIPE,
        )
        decoded = plistlib.loads(result.stdout)
        assert decoded["name"] == name, (name, decoded["name"])
        assert decoded["deviceid"] == "12:34:56:78:9A:BC"
        assert decoded["model"] == "airplay-esp32"
        assert decoded["statusFlags"] == 0x404
        assert decoded["pi"] == "1f0b0a39-6a4e-4d1c-9e5a-2b8f3c7d6e10"
        assert decoded["psi"] == "8c2d4e6f-0a1b-4c3d-8e5f-60718293a4b5"
        assert decoded["initialVolume"] == -24.0  # senders read the volume here
    for encoded in INVALID_NAMES:
        result = subprocess.run(
            [str(build / "test"), encoded], capture_output=True,
        )
        assert result.returncode == 2 and not result.stdout, (
            encoded, result.returncode, result.stderr.decode(errors="replace")
        )

    # POST /configure response, decoded independently.
    result = subprocess.run([str(build / "test"), "configure"], check=True,
                            stdout=subprocess.PIPE)
    assert plistlib.loads(result.stdout) == {
        "Identifier": "1f0b0a39-6a4e-4d1c-9e5a-2b8f3c7d6e10",
        "Enable_HK_Access_Control": True,
        "PublicKey": bytes(range(32)),
        "Device_Name": "Café",
        "Access_Control_Level": 2,
    }

    # POST /configure requests, as the Home app might send them.
    def parse(body):
        result = subprocess.run([str(build / "test"), "parse-configure"],
                                input=body, check=True, stdout=subprocess.PIPE)
        return dict(line.split("=", 1)
                    for line in result.stdout.decode().splitlines())

    binary = plistlib.FMT_BINARY
    request = {"ConfigurationDictionary": {
        "Enable_HK_Access_Control": True, "Access_Control_Level": 1,
        "Device_Name": "Kitchen", "Password": "1234"}}
    assert parse(plistlib.dumps(request, fmt=binary)) == {
        "enable": "1", "level": "1", "password": "1234",
        "toplevel_name": "-"}
    request = {"ConfigurationDictionary": {
        "Enable_HK_Access_Control": False}, "Device_Name": "Top"}
    assert parse(plistlib.dumps(request, fmt=binary)) == {
        "enable": "0", "level": "-", "password": "-", "toplevel_name": "Top"}
    # Flags sent as integers still count.
    request = {"ConfigurationDictionary": {"Enable_HK_Access_Control": 1}}
    assert parse(plistlib.dumps(request, fmt=binary))["enable"] == "1"
    # Keys at the wrong level, wrong types and garbage find nothing.
    request = {"Enable_HK_Access_Control": True, "Access_Control_Level": 2}
    assert parse(plistlib.dumps(request, fmt=binary))["enable"] == "-"
    request = {"ConfigurationDictionary": [1, 2, 3]}
    assert parse(plistlib.dumps(request, fmt=binary))["enable"] == "-"
    request = {"ConfigurationDictionary": {"Access_Control_Level": "2"}}
    assert parse(plistlib.dumps(request, fmt=binary))["level"] == "-"
    garbage = bytearray(plistlib.dumps(
        {"ConfigurationDictionary": {"Access_Control_Level": 1}}, fmt=binary))
    garbage[-9] = 0xFF  # offset table points past the end
    assert parse(bytes(garbage))["level"] == "-"
    assert parse(b"bplist00" + b"\xff" * 40)["level"] == "-"
    print("PASS: /configure response and request parsing, every truncation")

    # SETPEERS (an array of addresses) and SETPEERSX (dictionaries with an
    # Addresses array): every string comes out, wherever it is held.
    def strings(body):
        result = subprocess.run([str(build / "test"), "strings"], input=body,
                                check=True, stdout=subprocess.PIPE)
        return set(result.stdout.decode().splitlines())

    peers = ["192.168.1.10", "fe80::1c2b:3d4e:5f60:7182", "192.168.1.11"]
    assert strings(plistlib.dumps(peers, fmt=binary)) == set(peers)
    peersx = [{"Addresses": peers[:2], "ID": "A1B2C3D4-0000-4000-8000-1234",
               "SupportsClockPortMatchingOverride": True},
              {"Addresses": ["192.168.1.11"], "ID": "E5F6",
               "ClockPorts": {"E5F6": 319}}]
    found = strings(plistlib.dumps(peersx, fmt=binary))
    assert set(peers) <= found, found
    assert strings(b"bplist00" + b"\xff" * 40) == set()
    print("PASS: SETPEERS/SETPEERSX peer strings, every truncation")

    print(
        f"PASS: {len(VALID_NAMES)} Unicode round-trips with every output capacity; "
        f"{len(INVALID_NAMES)} malformed UTF-8 sequences rejected"
    )

    # AirPlay 2 remote control over the event channel: the NSKeyedArchiver of
    # the group UUID, the MediaRemote command and the volume notification,
    # in the shape Shairport Sync sends (remote/remote.c).
    command[command.index(str(HERE / "test.c"))] = str(HERE / "remote_test.c")
    command[-1] = str(build / "remote_test")
    print("Remote control plist tests", flush=True)
    subprocess.run(command, check=True)

    def remote(*args):
        result = subprocess.run(
            [str(build / "remote_test"), *map(str, args)],
            check=True, stdout=subprocess.PIPE,
        )
        return plistlib.loads(result.stdout)

    GROUP = "343F4AF7-9158-4466-AC59-250A1281FFD6"
    ARCHIVE = {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": plistlib.UID(1)},
        "$objects": [
            "$null",
            {"NS.objects": [plistlib.UID(2)], "$class": plistlib.UID(3)},
            GROUP,
            {"$classname": "NSMutableArray",
             "$classes": ["NSMutableArray", "NSArray", "NSObject"]},
        ],
    }
    assert remote("archive", GROUP) == ARCHIVE

    for number in (0, 1, 2, 3, 4, 5):
        decoded = remote("command", number, GROUP)
        params = decoded.pop("params")
        assert decoded == {"type": "sendMediaRemoteCommand",
                           "modernMediaRemoteCommand": str(number)}, decoded
        archive = params.pop("kMRMediaRemoteOptionDestinationDeviceUIDs")
        assert plistlib.loads(archive) == ARCHIVE
        assert params == {
            "kMRMediaRemoteOptionSendOptionsNumber": 0,
            "kMRMediaRemoteOptionCommandID":
                "11111111-2222-4333-8444-555555555555",
            "kMRMediaRemoteOptionIsRedirectingCommand": True,
        }, params

    for volume in (0.0, 0.42, 1.0):
        assert remote("volume", volume) == {
            "type": "sendMediaRemoteCommand", "value": "dvlc",
            "volume": volume, "params": {"volume": volume},
        }

    print("PASS: group archive, 6 MediaRemote commands and 3 volume "
          "notifications decode as expected with every output capacity")

    # MediaRemote relay (Shairport Sync's mrp_relay.c): the {params: {data}}
    # body around a relayed message, at sizes that need 1-, 2- and 4-byte
    # lengths, the session request and the empty answer.
    def pattern(n):
        return bytes((i * 7 + 3) & 0xFF for i in range(n))

    for size in (1, 14, 15, 255, 256, 65535, 65536, 70000):
        assert remote("data", size) == {"params": {"data": pattern(size)}}
    assert remote("create", 7, "6A1E0F2C-0000-4000-8000-000000000020") == {
        "type": "remoteConrolSessionCreate", "streamID": 7,
        "clientTypeUUID": "1910A70F-DBC0-4242-AF95-115DB30604E1",
        "clientUUID": "6A1E0F2C-0000-4000-8000-000000000020",
    }
    assert remote("empty") == {}
    # rtsp_relay.c builds the session request into RELAY_CREATE_MAX bytes.
    relay_c = (ROOT / "main/rtsp/rtsp_relay.c").read_text()
    create_max = int(re.search(r"#define RELAY_CREATE_MAX\s+(\d+)",
                               relay_c).group(1))
    longest = subprocess.run(
        [str(build / "remote_test"), "create", str(2**32 - 1),
         "6A1E0F2C-0000-4000-8000-000000000020"],
        check=True, stdout=subprocess.PIPE).stdout
    assert len(longest) <= create_max, (len(longest), create_max)

    def extract(body):
        result = subprocess.run([str(build / "remote_test"), "extract"],
                                input=body, check=True, stdout=subprocess.PIPE)
        return result.stdout.decode().strip()

    blob = pattern(300)
    sent = {"params": {"data": blob}, "type": "x"}
    assert extract(plistlib.dumps(sent, fmt=binary)) == blob.hex()
    assert extract(plistlib.dumps({"params": {"data": b""}},
                                  fmt=binary)) == ""
    assert extract(plistlib.dumps({"data": blob}, fmt=binary)) == "-"
    assert extract(plistlib.dumps({"params": {"data": "text"}},
                                  fmt=binary)) == "-"
    assert extract(plistlib.dumps({"params": [blob]}, fmt=binary)) == "-"
    whole = plistlib.dumps(sent, fmt=binary)
    for cut in range(len(whole)):
        assert extract(whole[:cut]) == "-", cut
    print("PASS: relay {params: {data}} bodies up to 70000 bytes, session "
          "request and empty answer; params.data read in place, every "
          "truncation refused")
