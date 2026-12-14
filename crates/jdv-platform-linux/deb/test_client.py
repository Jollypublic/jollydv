#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The package tests' protocol client, for spec/protocol.md §3 steps 2 to 4.

Usage: python3 test_client.py <login answer> [older]. With the token from the /login answer it sends `auth`, `hello`
and `session_select` over /ws on 127.0.0.1:8443, echoing each `clock`, until `layout` says the session is up, and exits
0. Otherwise it says on stderr why it gave up. With `older` its `hello` is the one the upgrade test's older release
takes, protocol 1's. test-lib.sh's `attach` runs it; it is not shipped in the package.
"""
import base64, json, os, socket, ssl, struct, sys, time

def cbor(v):  # what hello and session_select hold: uints under 65536, and ASCII strings, arrays and maps under 24
    if isinstance(v, int):
        return bytes([v] if v < 24 else [24, v] if v < 256 else [25, v >> 8, v & 255])
    if isinstance(v, str):
        return bytes([0x60 | len(v)]) + v.encode()
    if isinstance(v, list):
        return bytes([0x80 | len(v)]) + b"".join(map(cbor, v))
    return bytes([0xA0 | len(v)]) + b"".join(cbor(k) + cbor(x) for k, x in v.items())

def send(kind, body, flags=1):  # one message (protocol §1) of under 118 bytes, as a masked binary frame
    msg = struct.pack("<BHBI", 0, kind, flags, len(body)) + body
    mask = os.urandom(4)
    s.sendall(bytes([0x82, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))

def recv():  # the next binary frame's message; jdvd's frames aren't masked
    while True:
        h = f.read(2)
        if len(h) < 2 or h[0] & 15 == 8:
            sys.exit("jdvd closed the connection")
        n = h[1] if h[1] < 126 else int.from_bytes(f.read(2 if h[1] == 126 else 8), "big")
        msg = f.read(n)
        if h[0] & 15 == 2:
            return msg

token = json.load(open(sys.argv[1]))["token"]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # jdvd's own certificate, as curl -k
ctx.set_alpn_protocols(["http/1.1"])
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8443), timeout=15))
s.sendall(b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nOrigin: https://127.0.0.1:8443\r\nConnection: Upgrade\r\n"
          b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
          + base64.b64encode(os.urandom(16)) + b"\r\n\r\n")
f = s.makefile("rb")
status = f.readline().decode().strip()
if " 101" not in status:
    sys.exit("the /ws upgrade answered " + (status or "nothing"))
while f.readline() not in (b"\r\n", b""):
    pass
hello = {"protocol_version": 2, "codecs": ["vp9"], "max_resolution": [1280, 720], "transport": ["websocket"],
         "extensions": {}}
if sys.argv[2:] == ["older"]:  # the release before the upgrade speaks protocol 1
    hello = {"proto": 1, "codecs": ["vp9"], "max_res": [1280, 720],  # retired-name-kept: the older release's hello
             "transport": ["websocket"], "extensions": {}}
replies = {2: (3, cbor(hello)), 4: (5, cbor({"role": "owner"}))}  # auth_ok: hello; welcome: session_select
send(1, base64.urlsafe_b64decode(token + "="), 0)
end = time.monotonic() + 60
while time.monotonic() < end:
    msg = recv()
    kind = struct.unpack_from("<xH", msg)[0]
    if kind == 8:  # clock: echoed, so jdvd keeps the connection while it makes the session
        send(8, msg[8:])
    elif kind in replies:
        send(*replies[kind])
    elif kind == 6:  # layout
        sys.exit(0)
    elif kind in (14, 15):
        sys.exit("jdvd answered %s %r" % ("error" if kind == 14 else "bye", msg[8:]))
sys.exit("no layout in 60 s")
