"""python test_vault.py: the vault module against the contract's own vectors (../vault-vectors.json): one-time keys,
signatures, digests, keyContext and calldata exactly as QuantumVault (and the JavaScript package) compute them."""
import json
import os
import sys

from Crypto.Hash import keccak

from flyai_agent_log.vault import (JsonRpcError, LEN, TOKENS, cancel_digest, digits, key_context, key_hash, new_phrase, phrase_key,
                                   phrase_valid, seed_of, setup_tx, sign, verify_key_hash, withdraw_digest, withdraw_tx, Vault)

failed = 0


def check(name, ok, detail=""):
    global failed
    print(f"{'ok  ' if ok else 'FAIL'} {name}{'  (' + detail + ')' if detail else ''}")
    failed += 0 if ok else 1


def of(s):
    return "0x" + keccak.new(digest_bits=256, data=s.encode()).hexdigest()


V = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vault-vectors.json")))
w = V["wots"]
check("the vectors' phrase is valid", phrase_valid(w["phrase"]))
seed = seed_of(w["phrase"])
for c in w["cases"]:
    i = c["index"]
    ctx = key_context(w["owner"], i, w["chainId"], w["vault"])
    check(f"key #{i}: keyContext", ctx == c["ctx"])
    check(f"key #{i}: key hash", key_hash(seed, i, ctx) == c["key"])
    check(f"key #{i}: digits", digits(c["digest"]) == c["digits"])
    sig = sign(seed, i, ctx, c["digest"])
    check(f"key #{i}: signature equals the contract test's", sig == c["sig"])
    check(f"key #{i}: verifies to the key", verify_key_hash(ctx, c["digest"], sig) == c["key"])
    other = "0x" + ("1" if c["digest"][2] == "0" else "0") + c["digest"][3:]
    check(f"key #{i}: not for another message", verify_key_hash(ctx, other, sig) != c["key"])
    check(f"key #{i}: phrase_key", phrase_key(w["phrase"], w["owner"], i, w["chainId"], w["vault"]) == c["key"])

d = V["digests"]
key, index = of(d["key"]["of"]), int(d["index"])
for i, x in enumerate(d["withdraw"]):
    check(f"withdraw_digest #{i} equals the contract's", withdraw_digest(d["owner"], index, key, x["tokens"], [int(a) for a in x["amounts"]],
          x["to"], int(x["deadline"]), of(x["nextKey"]["of"]), d["chainId"], d["vault"]) == x["digest"])
for i, x in enumerate(d["cancel"]):
    check(f"cancel_digest #{i} equals the contract's", cancel_digest(d["owner"], index, key, int(x["deadline"]), of(x["nextKey"]["of"]),
          d["chainId"], d["vault"]) == x["digest"])
check("keyContext equals the contract's", key_context(d["owner"], int(d["keyContext"]["index"]), d["chainId"], d["vault"]) == d["keyContext"]["ctx"])

cd = V["calldata"]
s = setup_tx(w["phrase"], w["owner"], w["vault"], w["chainId"])
check("setup_tx calldata", s["data"] == cd["setup"] and s["to"] == w["vault"])
wt = withdraw_tx([TOKENS["FLYAI"], TOKENS["ETH"]], [5, 7], w["owner"], 99, [of(f"s{j}") for j in range(LEN)], of("next"), w["vault"])
check("withdraw_tx calldata", wt["data"] == cd["withdraw"])

p = new_phrase()
check("new_phrase makes 24 valid words", len(p.split()) == 24 and phrase_valid(p))
words = p.split()
words[0] = "ability" if words[0] == "abandon" else "abandon"
check("a changed word fails the checksum", not phrase_valid(" ".join(words)))
check("case and spaces don't matter", phrase_valid("  " + p.upper().replace(" ", "   ") + " "))

v = Vault()
v._call = lambda _: (_ for _ in ()).throw(JsonRpcError("eth_call", {"code": 3, "message": "execution reverted"}))
try:
    v.version()
    check("vault version reverts fail closed by default", False)
except RuntimeError:
    check("vault version reverts fail closed by default", True)
v = Vault(legacy_version=True)
v._call = lambda _: (_ for _ in ()).throw(JsonRpcError("eth_call", {"code": 3, "message": "execution reverted"}))
check("explicit legacy vault option enables v1 recovery", v.version() == 1)
v._call = lambda _: "0x" + "0" * 63 + "2"
check("vault quantumVersion response is preserved", v.version() == 2)
for malformed in ("0x2", "0x" + "0" * 64, "0x" + format((1 << 53), "064x")):
    v._call = lambda _=None, m=malformed: m
    try:
        v.version()
        check("vault rejects invalid quantumVersion words", False)
    except ValueError:
        check("vault rejects invalid quantumVersion words", True)
v._call = lambda _: (_ for _ in ()).throw(RuntimeError("RPC unavailable"))
try:
    v.version()
    check("vault RPC failures do not silently select v1 recovery", False)
except RuntimeError as error:
    check("vault RPC failures do not silently select v1 recovery", str(error) == "RPC unavailable")
v = Vault(legacy_version=True)
v._call = lambda _: (_ for _ in ()).throw(RuntimeError("RPC unavailable"))
try:
    v.version()
    check("legacy opt-in does not mask vault RPC failures", False)
except RuntimeError as error:
    check("legacy opt-in does not mask vault RPC failures", str(error) == "RPC unavailable")

print(f"{failed} FAILED" if failed else "all ok")
sys.exit(1 if failed else 0)
