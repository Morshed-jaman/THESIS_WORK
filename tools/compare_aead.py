import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import argparse
import csv
import os
import time
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305
try:
    from Crypto.Cipher import ASCON
except Exception:
    ASCON = None

from centralhub.hybrid.crypto import hybrid_encrypt, hybrid_decrypt
from centralhub.hybrid.message import build_ad

def time_once(fn):
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0

def ensure_out(out_dir: str) -> Path:
    out = Path(out_dir)
    (out / "csv").mkdir(parents=True, exist_ok=True)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evaluation")
    ap.add_argument("--seed", type=int, default=123)
    ap.add_argument("--iters", type=int, default=200)
    ap.add_argument("--payload", type=int, default=2048)
    args = ap.parse_args()

    out = ensure_out(args.out)

    device="dev1"; topic="thesis/compare"; seq=1; ts=1700000000; ct="application/octet-stream"
    pt=os.urandom(args.payload)
    ad=build_ad(device, topic, seq, ts, ct)

    rows=[]

    # ChaCha20-Poly1305
    key=os.urandom(32); nonce=os.urandom(12)
    def ch_enc():
        nonlocal ch_ct, ch_tag
        c=ChaCha20_Poly1305.new(key=key, nonce=nonce)
        c.update(ad)
        ch_ct, ch_tag = c.encrypt_and_digest(pt)
    def ch_dec():
        c=ChaCha20_Poly1305.new(key=key, nonce=nonce)
        c.update(ad)
        _=c.decrypt_and_verify(ch_ct, ch_tag)
    ch_ct=b""; ch_tag=b""
    ch_enc_t=[time_once(ch_enc) for _ in range(args.iters)]
    ch_dec_t=[time_once(ch_dec) for _ in range(args.iters)]
    rows.append({"scheme":"ChaCha20-Poly1305","payload_bytes":args.payload,"enc_s":sum(ch_enc_t)/len(ch_enc_t),"dec_s":sum(ch_dec_t)/len(ch_dec_t),"overhead_bytes":12+16})

    # ASCON-128
    if ASCON is not None:
        akey=os.urandom(16); anonce=os.urandom(16)
        def a_enc():
            nonlocal a_ct, a_tag
            c=ASCON.new(key=akey, mode=ASCON.MODE_128, nonce=anonce)
            c.update(ad)
            a_ct, a_tag = c.encrypt_and_digest(pt)
        def a_dec():
            c=ASCON.new(key=akey, mode=ASCON.MODE_128, nonce=anonce)
            c.update(ad)
            _=c.decrypt_and_verify(a_ct, a_tag)
        a_ct=b""; a_tag=b""
        a_enc_t=[time_once(a_enc) for _ in range(args.iters)]
        a_dec_t=[time_once(a_dec) for _ in range(args.iters)]
        rows.append({"scheme":"ASCON-128","payload_bytes":args.payload,"enc_s":sum(a_enc_t)/len(a_enc_t),"dec_s":sum(a_dec_t)/len(a_dec_t),"overhead_bytes":16+16})
    else:
        rows.append({"scheme":"ASCON-128","payload_bytes":args.payload,"enc_s":None,"dec_s":None,"overhead_bytes":16+16})

    # Hybrid
    def h_enc():
        nonlocal env
        env = hybrid_encrypt(device, topic, seq, pt, content_type=ct, ts=ts)
    def h_dec():
        _=hybrid_decrypt(env)
    env=None
    h_enc_t=[time_once(h_enc) for _ in range(args.iters)]
    h_dec_t=[time_once(h_dec) for _ in range(args.iters)]
    rows.append({"scheme":"Hybrid(ASCON-wrap + ChaCha-payload)","payload_bytes":args.payload,"enc_s":sum(h_enc_t)/len(h_enc_t),"dec_s":sum(h_dec_t)/len(h_dec_t),"overhead_bytes":(16+16)+(12+16)+32})

    for r in rows:
        r["enc_Bps"] = (r["payload_bytes"]/r["enc_s"]) if r["enc_s"] else None
        r["dec_Bps"] = (r["payload_bytes"]/r["dec_s"]) if r["dec_s"] else None

    csv_path = out/"csv"/"compare_results.csv"
    with open(csv_path,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("✓ compare_results.csv generated")
    print(f"✓ AEAD comparison written to: {csv_path}")

if __name__ == "__main__":
    main()
