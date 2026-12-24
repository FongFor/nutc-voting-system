"""
benchmark/hash_rsa_bench.py — 雜湊演算法與 RSA 金鑰長度之運算耗時評估

研究問題：
  本系統所有雜湊運算目前皆採 SHA-256。若改用 SHA-512、SHA3-256/512 或
  BLAKE2s/2b，各密碼學元件之耗時如何變化？RSA 金鑰長度（2048/3072/4096）
  的影響又有多大？效能瓶頸在雜湊還是在 RSA 模指數運算？

三組對照：
  SHA-2 家族：SHA-256（系統現行）、SHA-512
  SHA-3 家族：SHA3-256、SHA3-512
  BLAKE2 家族：BLAKE2s（256 位元）、BLAKE2b（512 位元）

實驗項目（對應系統中實際使用雜湊之位置）：
  E1 原始雜湊吞吐量（64 B / 1 KB / 1 MB）
  E2 盲簽章 FDH（MGF1 擴展）× 金鑰長度
  E3 盲簽章完整流程分段耗時：FDH+盲化、TPA 簽署、去盲化、驗證
  E4 RSA-OAEP 加解密（數位信封中加密 AES 金鑰）
  E5 RSA-PSS 簽章與驗證（服務間封包簽署）
  E6 Merkle Tree 建樹（2,500 張選票）與單張選票驗證路徑檢查

實作方式：FDH 與 Merkle Tree 依 shared/ 中的實作改寫為可替換雜湊函數之版本，
並以 SHA-256 版本與系統原始程式輸出逐位元比對，確認改寫未改變演算法。

執行：python benchmark/hash_rsa_bench.py [--quick]
輸出：benchmark/results/bench_<時間>.json 與同名 .csv
"""

import argparse
import csv
import hashlib
import json
import os
import platform
import secrets
import statistics
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from shared import blind_signature as bs_ref
from shared.merkle_tree import MerkleTree as MerkleRef

# ── 受測雜湊演算法 ──────────────────────────────────────────────
HASHES = [
    # (顯示名稱, 家族, hashlib 名稱, cryptography 類別建構子, 輸出位元組)
    ("SHA-256",  "SHA-2",  "sha256",   lambda: hashes.SHA256(),     32),
    ("SHA-512",  "SHA-2",  "sha512",   lambda: hashes.SHA512(),     64),
    ("SHA3-256", "SHA-3",  "sha3_256", lambda: hashes.SHA3_256(),   32),
    ("SHA3-512", "SHA-3",  "sha3_512", lambda: hashes.SHA3_512(),   64),
    ("BLAKE2s",  "BLAKE2", "blake2s",  lambda: hashes.BLAKE2s(32),  32),
    ("BLAKE2b",  "BLAKE2", "blake2b",  lambda: hashes.BLAKE2b(64),  64),
]
KEY_SIZES = [2048, 3072, 4096]
MERKLE_LEAVES = 2500  # 與壓力測試之模擬選民數一致


# ── 計時工具 ────────────────────────────────────────────────────
def measure(fn, repeat, warmup=3):
    """回傳每次呼叫耗時（微秒）的統計值。"""
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(repeat):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1000)
    samples.sort()
    return {
        "n": repeat,
        "median_us": statistics.median(samples),
        "mean_us": statistics.fmean(samples),
        "stdev_us": statistics.stdev(samples) if repeat > 1 else 0.0,
        "p95_us": samples[min(repeat - 1, int(repeat * 0.95))],
        "min_us": samples[0],
    }


# ── 可替換雜湊之 FDH（與 shared/blind_signature.fdh 相同演算法）───
def fdh(m: bytes, n_bits: int, hname: str) -> int:
    target_bytes = (n_bits + 7) // 8
    mask = b""
    counter = 0
    while len(mask) < target_bytes:
        mask += hashlib.new(hname, m + counter.to_bytes(4, "big")).digest()
        counter += 1
    mask = mask[:target_bytes]
    excess_bits = (8 * target_bytes) - n_bits + 1
    if excess_bits > 0:
        mask = bytearray(mask)
        mask[0] &= (0xFF >> excess_bits)
        mask = bytes(mask)
    return int.from_bytes(mask, "big")


# ── 可替換雜湊之 Merkle Tree（與 shared/merkle_tree 相同演算法）────
def merkle_build(m_hex_list, hname):
    def h_leaf(m):
        h = hashlib.new(hname); h.update(b"\x00"); h.update(m.encode()); return h.hexdigest()

    def h_node(l, r):
        h = hashlib.new(hname); h.update(b"\x01"); h.update(l.encode()); h.update(r.encode()); return h.hexdigest()

    layers = [[h_leaf(m) for m in m_hex_list]]
    cur = layers[0]
    while len(cur) > 1:
        nxt = [h_node(cur[i], cur[i + 1]) for i in range(0, len(cur) - 1, 2)]
        if len(cur) % 2:
            nxt.append(cur[-1])
        layers.append(nxt)
        cur = nxt
    return layers, h_leaf, h_node


def merkle_proof(layers, index):
    proof, idx = [], index
    for layer in layers[:-1]:
        if idx % 2 == 0:
            if idx + 1 < len(layer):
                proof.append((layer[idx + 1], "right"))
        else:
            proof.append((layer[idx - 1], "left"))
        idx //= 2
    return proof


def merkle_verify(m_hex, proof, root, h_leaf, h_node):
    cur = h_leaf(m_hex)
    for sib, pos in proof:
        cur = h_node(sib, cur) if pos == "left" else h_node(cur, sib)
    return cur == root


# ── 正確性檢查：改寫版 SHA-256 必須與系統原始程式一致 ──────────
def self_check(keys):
    n = keys[2048].public_key().public_numbers().n
    msg = hashlib.sha256(b"self-check").digest()
    assert fdh(msg, n.bit_length(), "sha256") == bs_ref.fdh(msg, n.bit_length()), "FDH 與系統實作不一致"
    leaves = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(37)]
    layers, *_ = merkle_build(leaves, "sha256")
    assert layers[-1][0] == MerkleRef(leaves).get_root(), "Merkle root 與系統實作不一致"
    return True


# ── 各實驗 ──────────────────────────────────────────────────────
def e1_raw_hash(rows, quick):
    sizes = [(64, "64 B"), (1024, "1 KB"), (1024 * 1024, "1 MB")]
    for name, fam, hname, _, _ in HASHES:
        for size, label in sizes:
            data = secrets.token_bytes(size)
            rep = (20 if quick else 100) if size >= 1024 * 1024 else (2000 if quick else 20000)
            st = measure(lambda: hashlib.new(hname, data).digest(), rep)
            st["throughput_MBps"] = size / st["median_us"]  # bytes/µs == MB/s
            rows.append({"exp": "E1_raw_hash", "hash": name, "family": fam, "param": label, **st})


def e2_e3_blind(rows, keys, quick):
    rep_fast = 300 if quick else 2000
    rep_slow = {2048: 30, 3072: 15, 4096: 10} if quick else {2048: 200, 3072: 100, 4096: 60}
    for bits in KEY_SIZES:
        priv = keys[bits]
        pn = priv.private_numbers()
        n, e, d = pn.public_numbers.n, pn.public_numbers.e, pn.d
        r = bs_ref.generate_blinding_factor(n)

        # 與雜湊無關之階段：每種金鑰長度只測一次
        m_prime = bs_ref.blind_message(fdh(b"x" * 32, bits, "sha256"), r, e, n)
        S = bs_ref.blind_sign(m_prime, d, n)
        rows.append({"exp": "E3_blind_sign_TPA", "hash": "(無關)", "family": "-", "param": bits,
                     **measure(lambda: bs_ref.blind_sign(m_prime, d, n), rep_slow[bits])})
        # 對照組：以中國餘數定理（CRT）計算相同之 S = m'^d mod n
        p, q, dp, dq, qinv = pn.p, pn.q, pn.dmp1, pn.dmq1, pn.iqmp

        def sign_crt():
            s1 = pow(m_prime, dp, p); s2 = pow(m_prime, dq, q)
            return s2 + q * ((qinv * (s1 - s2)) % p)
        assert sign_crt() == S, "CRT 簽署結果與直接計算不一致"
        rows.append({"exp": "E3_blind_sign_TPA_CRT", "hash": "(無關)", "family": "-", "param": bits,
                     **measure(sign_crt, rep_slow[bits] * 3)})
        rows.append({"exp": "E3_unblind", "hash": "(無關)", "family": "-", "param": bits,
                     **measure(lambda: bs_ref.unblind_signature(S, r, n), rep_fast)})
        rows.append({"exp": "E3_blind_message_only", "hash": "(無關)", "family": "-", "param": bits,
                     **measure(lambda: bs_ref.blind_message(m_prime, r, e, n), rep_fast)})

        for name, fam, hname, _, _ in HASHES:
            m = hashlib.new(hname, b"ballot-package").digest()
            # E2：FDH 本身
            rows.append({"exp": "E2_fdh", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: fdh(m, bits, hname), rep_fast)})
            # E3：選民端 FDH + 盲化
            rows.append({"exp": "E3_fdh_plus_blind", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: bs_ref.blind_message(fdh(m, bits, hname), r, e, n), rep_fast)})
            # E3：驗證 (S')^e mod n == FDH(m)
            mu = fdh(m, bits, hname)
            s_prime = bs_ref.unblind_signature(bs_ref.blind_sign(bs_ref.blind_message(mu, r, e, n), d, n), r, n)
            assert pow(s_prime, e, n) == mu, f"盲簽章驗證失敗 {name} {bits}"
            rows.append({"exp": "E3_verify", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: pow(s_prime, e, n) == fdh(m, bits, hname), rep_fast)})


def e4_oaep(rows, keys, quick):
    rep_enc = 300 if quick else 2000
    rep_dec = {2048: 50, 3072: 30, 4096: 20} if quick else {2048: 500, 3072: 300, 4096: 200}
    aes_key = os.urandom(32)
    for bits in KEY_SIZES:
        priv = keys[bits]; pub = priv.public_key()
        for name, fam, _, hcls, _ in HASHES:
            pad = padding.OAEP(mgf=padding.MGF1(hcls()), algorithm=hcls(), label=None)
            try:
                ct = pub.encrypt(aes_key, pad)
                assert priv.decrypt(ct, pad) == aes_key
            except Exception as ex:  # 部分組合 OpenSSL 不支援
                rows.append({"exp": "E4_oaep_encrypt", "hash": name, "family": fam, "param": bits, "unsupported": str(ex)[:120]})
                rows.append({"exp": "E4_oaep_decrypt", "hash": name, "family": fam, "param": bits, "unsupported": str(ex)[:120]})
                continue
            rows.append({"exp": "E4_oaep_encrypt", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: pub.encrypt(aes_key, pad), rep_enc)})
            rows.append({"exp": "E4_oaep_decrypt", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: priv.decrypt(ct, pad), rep_dec[bits])})


def e5_pss(rows, keys, quick):
    rep_sign = {2048: 50, 3072: 30, 4096: 20} if quick else {2048: 500, 3072: 300, 4096: 200}
    rep_ver = 300 if quick else 2000
    data = secrets.token_bytes(1024)  # 約略等於一個服務間 JSON 封包
    for bits in KEY_SIZES:
        priv = keys[bits]; pub = priv.public_key()
        for name, fam, _, hcls, _ in HASHES:
            pad = padding.PSS(mgf=padding.MGF1(hcls()), salt_length=padding.PSS.MAX_LENGTH)
            try:
                sig = priv.sign(data, pad, hcls())
                pub.verify(sig, data, pad, hcls())
            except Exception as ex:
                rows.append({"exp": "E5_pss_sign", "hash": name, "family": fam, "param": bits, "unsupported": str(ex)[:120]})
                rows.append({"exp": "E5_pss_verify", "hash": name, "family": fam, "param": bits, "unsupported": str(ex)[:120]})
                continue
            rows.append({"exp": "E5_pss_sign", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: priv.sign(data, pad, hcls()), rep_sign[bits])})
            rows.append({"exp": "E5_pss_verify", "hash": name, "family": fam, "param": bits,
                         **measure(lambda: pub.verify(sig, data, pad, hcls()), rep_ver)})


def e6_merkle(rows, quick):
    rep_build = 5 if quick else 30
    rep_ver = 500 if quick else 5000
    for name, fam, hname, _, _ in HASHES:
        leaves = [hashlib.new(hname, f"ballot-{i}".encode()).hexdigest() for i in range(MERKLE_LEAVES)]
        rows.append({"exp": "E6_merkle_build", "hash": name, "family": fam, "param": MERKLE_LEAVES,
                     **measure(lambda: merkle_build(leaves, hname), rep_build, warmup=1)})
        layers, hl, hn = merkle_build(leaves, hname)
        root = layers[-1][0]
        idx = MERKLE_LEAVES // 3
        proof = merkle_proof(layers, idx)
        assert merkle_verify(leaves[idx], proof, root, hl, hn)
        rows.append({"exp": "E6_merkle_verify_proof", "hash": name, "family": fam, "param": MERKLE_LEAVES,
                     **measure(lambda: merkle_verify(leaves[idx], proof, root, hl, hn), rep_ver)})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="減少重複次數，用於檢查程式")
    args = ap.parse_args()

    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    os.makedirs(out_dir, exist_ok=True)

    print("產生 RSA 金鑰 ...", flush=True)
    keys = {b: rsa.generate_private_key(public_exponent=65537, key_size=b) for b in KEY_SIZES}
    self_check(keys)
    print("正確性檢查通過：改寫版 FDH / Merkle Tree 與系統原始實作一致", flush=True)

    rows = []
    for label, fn in [("E1 原始雜湊", lambda: e1_raw_hash(rows, args.quick)),
                      ("E2/E3 盲簽章", lambda: e2_e3_blind(rows, keys, args.quick)),
                      ("E4 RSA-OAEP", lambda: e4_oaep(rows, keys, args.quick)),
                      ("E5 RSA-PSS", lambda: e5_pss(rows, keys, args.quick)),
                      ("E6 Merkle Tree", lambda: e6_merkle(rows, args.quick))]:
        t0 = time.time()
        print(f"執行 {label} ...", end=" ", flush=True)
        fn()
        print(f"{time.time() - t0:.1f}s", flush=True)

    env = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "quick": args.quick,
        "python": sys.version.split()[0],
        "cryptography": cryptography.__version__,
        "openssl": __import__("cryptography.hazmat.backends.openssl", fromlist=["backend"]).backend.openssl_version_text(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }
    stamp = datetime.now().strftime("%Y%m%d%H%M")
    base = os.path.join(out_dir, f"bench_{stamp}{'_quick' if args.quick else ''}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump({"env": env, "rows": rows}, f, ensure_ascii=False, indent=1)
    fields = ["exp", "hash", "family", "param", "n", "median_us", "mean_us", "stdev_us", "p95_us", "min_us", "throughput_MBps", "unsupported"]
    with open(base + ".csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    print(f"完成，結果寫入 {base}.json / .csv")
    print(json.dumps(env, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
