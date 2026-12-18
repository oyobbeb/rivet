"""Run the Rivet launch protocol against a disposable software TPM."""

from hashlib import sha256
import json
from pathlib import Path
from subprocess import PIPE, Popen
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from launch import IDENTITY, device_message, openssl_device, post


def read_hex(tpm):
    line = tpm.stdout.readline().strip()
    if not line:
        raise RuntimeError("Missing TPM output")
    return bytes.fromhex(line).hex()


def exercise(binary, directory, tpm):
    key, sign = openssl_device(directory)
    # This isolated lab provisions the AK directly. Real deployments need trusted enrollment.
    policy = {"kind": "tpm2", "ak": read_hex(tpm), "pcr0": "00" * 32, "pcr7": "00" * 32}
    row = dict(IDENTITY, public_key=key.hex(), allow_launch=True, profile="standard", attestation=policy)
    path = directory / "policy.json"
    path.write_text(json.dumps({"audience": "demo.example", "devices": [row]}))

    with Popen([binary, path, "0"], stdout=PIPE, text=True) as server:
        try:
            port = urlsplit(server.stdout.readline().strip()).port
            if not port:
                raise RuntimeError("No server port")

            def proof():
                nonce = post(port, "challenge", IDENTITY, 200)["nonce"]
                return dict(IDENTITY, nonce=nonce, signature=sign(nonce))

            def attested(*, extend_pcr7=False):
                body = proof()
                binding = sha256(b"Rivet/attestation/v1\0" + key + device_message(body["nonce"]))
                operation = "extend7" if extend_pcr7 else "quote"
                print(operation, binding.hexdigest(), file=tpm.stdin, flush=True)
                body["attestation"] = {"quote": read_hex(tpm), "signature": read_hex(tpm)}
                return body

            incomplete = attested()
            post(port, "launch", {k: v for k, v in incomplete.items() if k != "attestation"}, 403)
            post(port, "launch", incomplete, 403)
            valid = attested()
            if post(port, "launch", valid, 200) != {"profile": "standard"}:
                raise RuntimeError("Unexpected launch profile")
            post(port, "launch", valid, 403)
            post(port, "launch", dict(proof(), attestation=valid["attestation"]), 403)
            post(port, "launch", attested(extend_pcr7=True), 403)
        finally:
            server.terminate()


def main(binary, image):
    command = [
        "docker", "run", "--rm", "-i", "--pull=never", "--network", "none",
        "--user", "65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m", "--", image,
    ]
    with TemporaryDirectory() as temp, Popen(command, stdin=PIPE, stdout=PIPE, text=True) as tpm:
        exercise(binary, Path(temp), tpm)
        tpm.stdin.close()
        if tpm.wait(timeout=10):
            raise RuntimeError("TPM helper failed")
    print("Approved once. Missing evidence, replay, stale quote and changed PCR 7 were denied.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: attested_launch.py SERVER_BINARY IMAGE_NAME")
    main(sys.argv[1], sys.argv[2])
