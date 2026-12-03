import csv
import os
import statistics
import sys
import time
from collections import defaultdict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (ec, ed25519, mldsa, mlkem, padding, rsa, x25519)
from cryptography.hazmat.primitives.ciphers.aead import (AESGCM, AESGCMSIV, ChaCha20Poly1305)

RUNS = 101
RSA_KEYGEN_RUNS = 21
AEAD_LENGTHS = [64, 1024, 16384, 1048576]


class TimingJournal:
    def __init__(self, path):
        self.file = open(path, "w", newline="")
        self.out = csv.writer(self.file)
        self.out.writerow(["part", "algorithm", "operation",
                           "message_bytes", "run", "nanoseconds"])

    def record_trials(self, part, algorithm, operation, fn, runs=RUNS,
                message_bytes=0, before=None):
        clock = time.perf_counter_ns
        rows = []
        for run in range(runs):
            if before is None:
                t0 = clock()
                fn()
                t1 = clock()
            else:
                arg = before()  # Prepare each nonce before starting the timer.
                t0 = clock()
                fn(arg)
                t1 = clock()
            rows.append((part, algorithm, operation, message_bytes, run, t1 - t0))
        self.out.writerows(rows)
        self.file.flush()
        print(f"  {algorithm:<16} {operation:<12} {message_bytes:>8}  done",
              flush=True)

    def finish_recording(self):
        self.file.close()


OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)

def time_rsa_transport(rec, bits):
    name = f"RSA-OAEP-{bits}"
    rec.record_trials("kem", name, "keygen",
                lambda: rsa.generate_private_key(65537, bits),
                runs=RSA_KEYGEN_RUNS)
    priv = rsa.generate_private_key(65537, bits)  # Reuse this key outside key-generation tests.
    pub = priv.public_key()

    def make_encapsulation():
        secret = os.urandom(32)
        return secret, pub.encrypt(secret, OAEP)

    def recover_shared_secret():
        return priv.decrypt(ct, OAEP)

    rec.record_trials("kem", name, "encapsulate", make_encapsulation)
    _, ct = make_encapsulation()
    rec.record_trials("kem", name, "decapsulate", recover_shared_secret)

def time_curve_exchange(rec, curve_cls, bits):
    name = f"ECDH-P-{bits}"
    curve = curve_cls()
    rec.record_trials("kem", name, "keygen", lambda: ec.generate_private_key(curve))
    priv = ec.generate_private_key(curve)
    pub = priv.public_key()

    def make_encapsulation():
        eph = ec.generate_private_key(curve)
        secret = eph.exchange(ec.ECDH(), pub)
        ct = eph.public_key().public_bytes(serialization.Encoding.X962, 
                        serialization.PublicFormat.UncompressedPoint)
        return secret, ct

    def recover_shared_secret():
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, ct)
        return priv.exchange(ec.ECDH(), eph_pub)

    rec.record_trials("kem", name, "encapsulate", make_encapsulation)
    _, ct = make_encapsulation()
    rec.record_trials("kem", name, "decapsulate", recover_shared_secret)

def time_x25519_exchange(rec):
    name = "X25519"
    rec.record_trials("kem", name, "keygen", x25519.X25519PrivateKey.generate)
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()

    def make_encapsulation():
        eph = x25519.X25519PrivateKey.generate()
        secret = eph.exchange(pub)
        return secret, eph.public_key().public_bytes_raw()

    def recover_shared_secret():
        eph_pub = x25519.X25519PublicKey.from_public_bytes(ct)
        return priv.exchange(eph_pub)

    rec.record_trials("kem", name, "encapsulate", make_encapsulation)
    _, ct = make_encapsulation()
    rec.record_trials("kem", name, "decapsulate", recover_shared_secret)

def time_lattice_kem(rec, key_cls, level):
    name = f"ML-KEM-{level}"
    rec.record_trials("kem", name, "keygen", key_cls.generate)
    priv = key_cls.generate()
    pub = priv.public_key()
    rec.record_trials("kem", name, "encapsulate", pub.encapsulate)
    _, ct = pub.encapsulate()  # Keep one ciphertext for every decapsulation.
    rec.record_trials("kem", name, "decapsulate", lambda: priv.decapsulate(ct))


PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                  salt_length=padding.PSS.DIGEST_LENGTH)

def time_rsa_signatures(rec, bits, msg):
    name = f"RSA-PSS-{bits}"
    rec.record_trials("signature", name, "keygen",
                lambda: rsa.generate_private_key(65537, bits),
                runs=RSA_KEYGEN_RUNS)
    priv = rsa.generate_private_key(65537, bits)  # Reuse this key outside key-generation tests.
    pub = priv.public_key()
    rec.record_trials("signature", name, "sign",
                lambda: priv.sign(msg, PSS, hashes.SHA256()))
    sig = priv.sign(msg, PSS, hashes.SHA256())
    rec.record_trials("signature", name, "verify",
                lambda: pub.verify(sig, msg, PSS, hashes.SHA256()))

def time_curve_signatures(rec, curve_cls, hash_cls, bits, msg):
    name = f"ECDSA-P-{bits}"
    curve = curve_cls()
    alg = ec.ECDSA(hash_cls())
    rec.record_trials("signature", name, "keygen",
                lambda: ec.generate_private_key(curve))
    priv = ec.generate_private_key(curve)
    pub = priv.public_key()
    rec.record_trials("signature", name, "sign", lambda: priv.sign(msg, alg))
    sig = priv.sign(msg, alg)
    rec.record_trials("signature", name, "verify", lambda: pub.verify(sig, msg, alg))

def time_direct_signatures(rec, name, key_cls, msg):
    rec.record_trials("signature", name, "keygen", key_cls.generate)
    priv = key_cls.generate()
    pub = priv.public_key()
    rec.record_trials("signature", name, "sign", lambda: priv.sign(msg))
    sig = priv.sign(msg)
    rec.record_trials("signature", name, "verify", lambda: pub.verify(sig, msg))

def time_authenticated_cipher(rec, name, cipher_cls, key_bytes):
    for length in AEAD_LENGTHS:
        aead = cipher_cls(os.urandom(key_bytes))
        msg = os.urandom(length)
        new_nonce = lambda: os.urandom(12)
        rec.record_trials("aead", name, "encrypt",
                    lambda nonce: aead.encrypt(nonce, msg, None),
                    message_bytes=length, before=new_nonce)
        nonce = os.urandom(12)
        ct = aead.encrypt(nonce, msg, None)
        rec.record_trials("aead", name, "decrypt",
                    lambda: aead.decrypt(nonce, ct, None),
                    message_bytes=length)


KEM_ALGS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384",
            "ECDH-P-521", "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384",
            "ECDSA-P-521", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD_ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305",
             "AES-256-GCM-SIV"]
COLOURS = ["#5b5ea6", "#d9879a", "#5aa56b", "#d9a441"]

def get_plot_backend():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    return plt

def read_trial_statistics(path):
    data = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if int(row["run"]) == 0:  # Keep the warm-up in raw data, but exclude it here.
                continue
            key = (row["algorithm"], row["operation"], int(row["message_bytes"]))
            data[key].append(int(row["nanoseconds"]))
    stats = {}
    for key, ns in data.items():
        q1, _, q3 = statistics.quantiles(ns, n=4)
        stats[key] = (statistics.median(ns) / 1e6, (q3 - q1) / 1e6, len(ns))
    return stats

def require_measurements(stats, algs, ops, lengths=(0,)):
    for algorithm in algs:
        for operation in ops:
            for length in lengths:
                if (algorithm, operation, length) not in stats:
                    raise SystemExit(f"missing data for {algorithm} {operation} {length}")

def export_summary_csv(outdir, name, rows, operations, with_length=False):
    columns = ["Algorithm"] + (["Message bytes"] if with_length else [])
    for operation in operations:
        columns.extend([f"{operation} median (ms)", f"{operation} IQR (ms)"])
    with open(os.path.join(outdir, f"table_{name}.csv"), "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(columns)
        writer.writerows(rows)

def draw_operation_bars(outdir, name, stats, algs, ops, title):
    plt = get_plot_backend()
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(ops)
    for i, op in enumerate(ops):
        xs = [j + (i - (len(ops) - 1) / 2) * width for j in range(len(algs))]
        ys = [stats[(a, op, 0)][0] for a in algs]
        ax.bar(xs, ys, width, label=op, color=COLOURS[i], edgecolor="black",
               linewidth=0.5)
    ax.set_yscale("log")
    ax.set_xticks(range(len(algs)))
    ax.set_xticklabels(algs, rotation=20, ha="right", fontfamily="monospace")
    ax.set_ylabel("Median time (ms)")
    ax.set_xlabel("Algorithm")
    ax.set_title(title)
    ax.grid(axis="y", which="major", alpha=0.4)
    ax.legend(prop={"family": "monospace"})
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, f"plot_{name}.png"), dpi=200)
    plt.close(fig)

def draw_encryption_scaling(outdir, stats, title):
    plt = get_plot_backend()
    fig, ax = plt.subplots(figsize=(8, 5.5))
    markers = ["o", "s", "^", "D"]
    for i, a in enumerate(AEAD_ALGS):
        ys = [stats[(a, "encrypt", n)][0] for n in AEAD_LENGTHS]
        ax.plot(AEAD_LENGTHS, ys, marker=markers[i], color=COLOURS[i], label=a)
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(AEAD_LENGTHS)
    ax.set_xticklabels(["64 B", "1 KiB", "16 KiB", "1 MiB"])
    ax.set_xlabel("Message length (bytes, log scale)")
    ax.set_ylabel("Median encrypt time (ms)")
    ax.set_title(title)
    ax.grid(which="major", alpha=0.4)
    ax.legend(prop={"family": "monospace"})
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "plot_aead.png"), dpi=200)
    plt.close(fig)

def summarize_results(outdir):
    stats = read_trial_statistics(os.path.join(outdir, "raw.csv"))
    label = os.path.basename(os.path.normpath(outdir))
    groups = [
        ("kem", KEM_ALGS, ["keygen", "encapsulate", "decapsulate"], "Key establishment"),
        ("signature", SIG_ALGS, ["keygen", "sign", "verify"], "Digital signatures"),
    ]
    for name, algorithms, operations, title in groups:
        require_measurements(stats, algorithms, operations)
        rows = [[algorithm] + [f"{value:.3g}" for operation in operations
                              for value in stats[(algorithm, operation, 0)][:2]]
                for algorithm in algorithms]
        export_summary_csv(outdir, name, rows, operations)
        draw_operation_bars(outdir, name, stats, algorithms, operations,
                 f"{title}: median time per operation ({label})")

    operations = ["encrypt", "decrypt"]
    require_measurements(stats, AEAD_ALGS, operations, AEAD_LENGTHS)
    rows = [[algorithm, length] + [f"{value:.3g}" for operation in operations
                                  for value in stats[(algorithm, operation, length)][:2]]
            for algorithm in AEAD_ALGS for length in AEAD_LENGTHS]
    export_summary_csv(outdir, "aead", rows, operations, with_length=True)
    draw_encryption_scaling(outdir, stats,
              f"Authenticated encryption: median encrypt time ({label})")
    print(f"{outdir}: CSV tables and plots written")

def run_cli():
    if len(sys.argv) != 2:
        sys.exit("usage: python my_project.py OUTPUT_DIR")
    outdir = sys.argv[1]
    execute_benchmark_suite(outdir)
    try:
        summarize_results(outdir)
    except ImportError:
        print("matplotlib is not installed: raw.csv is complete, but analysis did not finish.")

def execute_benchmark_suite(outdir):
    os.makedirs(outdir, exist_ok=True)
    rec = TimingJournal(os.path.join(outdir, "raw.csv"))
    start = time.time()

    print("Key establishment")
    for bits in (3072, 7680):
        time_rsa_transport(rec, bits)
    for curve, bits in ((ec.SECP256R1, 256), (ec.SECP384R1, 384), (ec.SECP521R1, 521)):
        time_curve_exchange(rec, curve, bits)
    time_x25519_exchange(rec)
    for key, level in ((mlkem.MLKEM768PrivateKey, 768), (mlkem.MLKEM1024PrivateKey, 1024)):
        time_lattice_kem(rec, key, level)

    print("Digital signatures")
    msg = os.urandom(1024)  # Share one message across all signature algorithms.
    for bits in (3072, 7680):
        time_rsa_signatures(rec, bits, msg)
    curves = ((ec.SECP256R1, hashes.SHA256, 256),
              (ec.SECP384R1, hashes.SHA384, 384),
              (ec.SECP521R1, hashes.SHA512, 521))
    for curve, digest, bits in curves:
        time_curve_signatures(rec, curve, digest, bits, msg)
    signatures = (("Ed25519", ed25519.Ed25519PrivateKey),
                  ("ML-DSA-44", mldsa.MLDSA44PrivateKey),
                  ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
                  ("ML-DSA-87", mldsa.MLDSA87PrivateKey))
    for name, key in signatures:
        time_direct_signatures(rec, name, key, msg)

    print("Authenticated encryption")
    ciphers = (("AES-128-GCM", AESGCM, 16), ("AES-256-GCM", AESGCM, 32),
               ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
               ("AES-256-GCM-SIV", AESGCMSIV, 32))
    for name, cipher, key_length in ciphers:
        time_authenticated_cipher(rec, name, cipher, key_length)

    rec.finish_recording()
    print(f"Finished in {time.time() - start:.0f} s; wrote {outdir}/raw.csv")


if __name__ == "__main__":
    run_cli()
