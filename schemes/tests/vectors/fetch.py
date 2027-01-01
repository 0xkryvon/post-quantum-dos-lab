#!/usr/bin/env python3
"""Fetch the official test vectors at pinned commits and keep what the tests use.

Run from anywhere: python3 schemes/tests/vectors/fetch.py
"""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen

RAW = "https://raw.githubusercontent.com"
WYCHEPROOF = (
    f"{RAW}/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d"
    "/testvectors_v1/mldsa_44_verify_test.json"
)
ACVP = (
    f"{RAW}/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    "/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json"
)
LEAN_SPHINCS = (
    f"{RAW}/ethereum/lean-sphincs/4731335eb2ecc97029a8efbe852cedef3b25624c"
    "/evm/test/LeanSphincs.t.sol"
)


def fetch(url):
    with urlopen(url, timeout=120) as response:
        return response.read().decode()


def wycheproof(text):
    return [
        {
            "id": test["tcId"],
            "comment": test["comment"],
            "public": group["publicKey"],
            "message": test["msg"],
            "context": test.get("ctx", ""),
            "signature": test["sig"],
            "valid": test["result"] == "valid",
        }
        for group in json.loads(text)["testGroups"]
        for test in group["tests"]
    ]


def acvp(text):
    return [
        {
            "id": test["tcId"],
            "comment": test["reason"],
            "public": test["pk"],
            "message": test["message"],
            "context": test["context"],
            "signature": test["signature"],
            "valid": test["testPassed"],
        }
        for group in json.loads(text)["testGroups"]
        if group["parameterSet"] == "SLH-DSA-SHA2-128s"
        and group["signatureInterface"] == "external"
        and group["preHash"] == "pure"
        for test in group["tests"]
    ]


def lean_sphincs(text):
    """Signatures from the official Python signer, as used by the verifier's own tests:
    `check` expects a valid one, `refused` one crafted to break a single rule."""
    body = re.compile(r"function test_(python_\w+)\(\)[^{]*\{\s*(check|refused)\((.*?)\n    \}", re.S)
    tests = []
    for name, verdict, arguments in body.findall(text):
        fields = re.findall(r'hex"([0-9a-f]+)"', arguments)
        if len(fields) == 3:
            test = dict(zip(("public", "message", "signature"), fields))
            tests.append({"comment": name, **test, "valid": verdict == "check"})
    return tests


def main():
    sets = {
        "mldsa44_wycheproof": (WYCHEPROOF, wycheproof),
        "slhdsa128s_acvp": (ACVP, acvp),
        "leansphincs_python": (LEAN_SPHINCS, lean_sphincs),
    }
    with ThreadPoolExecutor() as pool:
        texts = pool.map(fetch, [url for url, _ in sets.values()])
    for (name, (url, trim)), text in zip(sets.items(), texts):
        tests = trim(text)
        if not tests:
            raise SystemExit(f"{name}: no tests found, has the format changed?")
        out = Path(__file__).with_name(f"{name}.json")
        out.write_text(json.dumps({"source": url, "tests": tests}, indent=1) + "\n")
        print(f"{out.name}: {len(tests)} tests")


if __name__ == "__main__":
    main()
