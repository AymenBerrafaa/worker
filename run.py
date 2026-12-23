import hashlib, hmac, json, os, shutil, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

master = os.environ["APP_KEY"].strip().encode()
if len(master) < 40: sys.exit("APP_KEY missing or too short")
sub = lambda label: hmac.new(master, label, hashlib.sha256).digest()
box, tag = AESGCM(sub(b"enc")), sub(b"mac")

def seal(b):
    n = hmac.new(tag, b, hashlib.sha256).digest()
    return n.hex()[24:56], n[:12] + box.encrypt(n[:12], b, None)
def unseal(b): return box.decrypt(b[:12], b[12:], None)

def main(mode, src, dst):
    if mode == "pack":
        shutil.rmtree(dst, ignore_errors=True); os.makedirs(dst); index = {}
        for r, _, fs in os.walk(src):
            for f in fs:
                p = os.path.join(r, f); name, blob = seal(open(p, "rb").read())
                index[os.path.relpath(p, src).replace(os.sep, "/")] = name
                open(os.path.join(dst, name), "wb").write(blob)
        open(os.path.join(dst, "index"), "wb").write(seal(json.dumps(index, sort_keys=True).encode())[1])
    else:
        root = os.path.realpath(dst)
        for p, name in json.loads(unseal(open(os.path.join(src, "index"), "rb").read())).items():
            out = os.path.realpath(os.path.join(root, p))
            if os.path.commonpath([root, out]) != root: sys.exit("bad path")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            open(out, "wb").write(unseal(open(os.path.join(src, name), "rb").read()))
main(*sys.argv[1:4])
