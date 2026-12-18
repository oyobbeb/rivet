"""Exercise the local HTTP service using a disposable, independently signed proof."""

import http.client
import json
from pathlib import Path
from subprocess import PIPE, Popen, check_output
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


IDENTITY = {"tenant": "acme", "device": "device-1"}


def post(port, route, body, expected):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", "/v1/" + route, json.dumps(body), {"Content-Type": "application/json"})
        response = conn.getresponse()
        data = response.read()
        if response.status != expected or response.getheader("Cache-Control") != "no-store":
            raise RuntimeError(f"{route} expected {expected}, received {response.status}")
        if expected == 200:
            return json.loads(data)
        if data:
            raise RuntimeError("Unexpected data in a denied response")
    finally:
        conn.close()


def exercise(binary, directory, public_key, sign):
    policy = directory / "policy.json"

    def register(allowed):
        row = dict(IDENTITY, public_key=public_key, allow_launch=allowed, profile="standard")
        staging = policy.with_suffix(".new")
        staging.write_text(json.dumps({"audience": "demo.example", "devices": [row]}))
        staging.replace(policy)

    register(True)
    with Popen([binary, policy, "0"], stdout=PIPE, text=True) as server:
        try:
            port = urlsplit(server.stdout.readline().strip()).port
            if not port:
                raise RuntimeError("No server port")
            nonce = post(port, "challenge", IDENTITY, 200)["nonce"]
            proof = dict(IDENTITY, nonce=nonce, signature=sign(nonce))
            if post(port, "launch", proof, 200) != {"profile": "standard"}:
                raise RuntimeError("Expected the assigned launch profile")
            post(port, "launch", proof, 403)
            post(port, "challenge", dict(IDENTITY, tenant="other"), 403)
            pending = post(port, "challenge", IDENTITY, 200)["nonce"]
            register(False)
            post(port, "challenge", IDENTITY, 403)
            if pending == nonce:
                raise RuntimeError("Reused nonce")
            policy.unlink()
            post(port, "challenge", IDENTITY, 503)
            print("Launch approved once. Replay, wrong tenant, revoked and missing policy checks passed.")
        finally:
            server.terminate()


def device_message(nonce):
    return b"Rivet/device/v1\0demo.example\0acme\0device-1\0launch\0" + bytes.fromhex(nonce)


def openssl_device(directory):
    def openssl(*args, data=None):
        return check_output(["openssl", *args], cwd=directory, input=data)

    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "device.pem")
    der = openssl("pkey", "-in", "device.pem", "-pubout", "-outform", "DER")
    if der[:-65].hex() != "3059301306072a8648ce3d020106082a8648ce3d030107034200":
        raise RuntimeError("Expected a P-256 subject public key")

    def sign(nonce):
        return openssl("dgst", "-sha256", "-sign", "device.pem", data=device_message(nonce)).hex()

    return der[-65:], sign


def run_openssl(binary, directory):
    public_key, sign = openssl_device(directory)
    exercise(binary, directory, public_key.hex(), sign)


def run_native(binary, directory, command):
    # A test client prints its public key, reads one nonce and returns one signature.
    with Popen(command, stdin=PIPE, stdout=PIPE, text=True) as client:
        def sign(nonce):
            print(nonce, file=client.stdin, flush=True)
            return client.stdout.readline().strip()

        try:
            exercise(binary, directory, client.stdout.readline().strip(), sign)
            if client.wait(timeout=5):
                raise RuntimeError("Client failed")
        finally:
            if client.poll() is None:
                client.terminate()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: launch.py SERVER_BINARY [CLIENT_COMMAND ...]")
    with TemporaryDirectory() as temp:
        if len(sys.argv) == 2:
            run_openssl(sys.argv[1], Path(temp))
        else:
            run_native(sys.argv[1], Path(temp), sys.argv[2:])
