import json
import shutil
import subprocess
from pathlib import Path

import pytest

from shared_crypto import protocol
from shared_crypto.exceptions import ProtocolError

PROTOCOL_JS = (
    Path(__file__).resolve().parents[2] / "Client/extension_chrome/crypto/protocol.js"
)
META = {"m": "POST", "p": "/api/é?q=1", "h": []}


def open_frame(private_key, frame):
    parsed = protocol.parse_request(frame)
    keys = protocol.derive_keys(private_key.decrypt(parsed.encrypted_secret, protocol.OAEP))
    return protocol.open_request(parsed, keys), keys


def test_round_trip(private_key):
    body = bytes(range(256))
    frame, client_keys = protocol.seal_request(private_key.public_key(), META, body)
    (meta, received), server_keys = open_frame(private_key, frame)
    assert (meta, received) == (META, body)
    reply = protocol.seal_response(server_keys, {"s": 200}, b"ok")
    assert protocol.open_response(client_keys, reply) == ({"s": 200}, b"ok")


def test_response_is_unreadable_without_its_request(private_key):
    _, first = protocol.seal_request(private_key.public_key(), META, b"")
    _, second = protocol.seal_request(private_key.public_key(), META, b"")
    reply = protocol.seal_response(first, {"s": 200}, b"secret")
    assert b"secret" not in reply and first.response not in reply
    with pytest.raises(ProtocolError):
        protocol.open_response(second, reply)


def test_every_part_of_the_request_is_authenticated(private_key):
    frame, _ = protocol.seal_request(private_key.public_key(), META, b"corps")
    parsed = protocol.parse_request(frame)
    keys = protocol.derive_keys(private_key.decrypt(parsed.encrypted_secret, protocol.OAEP))
    # kid, horodatage, iv, chiffré, étiquette
    for position in (4, 12, len(parsed.aad), len(parsed.aad) + 12, len(frame) - 1):
        altered = bytearray(frame)
        altered[position] ^= 1
        with pytest.raises(ProtocolError) as error:
            protocol.open_request(protocol.parse_request(bytes(altered)), keys)
        assert error.value.code == "decryption_failed"


@pytest.mark.parametrize("frame", [b"", b"SNV2", b"x" * 400, b"SNV2" + b"\xff" * 400])
def test_malformed_frames(frame):
    with pytest.raises(ProtocolError):
        protocol.parse_request(frame)


@pytest.mark.parametrize(
    "payload", [b"", b"\0\0\0\xff{}", b"\xff\xff\xff\xff", b"\0\0\0\x02[]", b"\0\0\0\x02{x"]
)
def test_malformed_payloads(payload):
    with pytest.raises(ProtocolError):
        protocol.unpack_payload(payload)


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js absent")
def test_javascript_twin_is_compatible(private_key):
    """protocol.js chiffre, Python déchiffre et répond, protocol.js ouvre la réponse."""
    spki = protocol.spki_bytes(private_key.public_key())
    script = f"""
      require({json.dumps(str(PROTOCOL_JS))});
      const P = globalThis.SecureNavProtocol;
      const lines = require('readline').createInterface({{ input: process.stdin }});
      const next = () => new Promise((resolve) => lines.once('line', resolve));
      (async () => {{
        const spki = new Uint8Array(Buffer.from(await next(), 'hex'));
        const kid = P.toHex(await P.sha256(spki)).slice(0, 16);
        const {{ frame, responseKey }} = await P.sealRequest(await P.importPublicKey(spki), kid,
          Date.now(), {json.dumps(META)}, new Uint8Array([0, 255, 7]));
        console.log(P.toHex(frame));
        const reply = await P.openResponse(
          responseKey, new Uint8Array(Buffer.from(await next(), 'hex')));
        console.log(JSON.stringify([reply.meta, [...reply.body]]));
        lines.close();
      }})();
    """
    node = subprocess.Popen(
        ["node", "-e", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    try:
        node.stdin.write(spki.hex() + "\n")
        node.stdin.flush()
        frame = bytes.fromhex(node.stdout.readline())
        assert protocol.parse_request(frame).kid == protocol.key_id(spki)
        (meta, body), keys = open_frame(private_key, frame)
        assert (meta, body) == (META, b"\0\xff\x07")
        node.stdin.write(protocol.seal_response(keys, {"s": 201}, b"\x01\x02").hex() + "\n")
        node.stdin.flush()
        assert json.loads(node.stdout.readline()) == [{"s": 201}, [1, 2]]
    finally:
        node.stdin.close()
        node.wait(timeout=10)
        node.stdout.close()
