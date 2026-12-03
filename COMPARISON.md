# Comparison of fresh measurements

The laptop run used an HP 250 G8 with an Intel Core i7-1165G7, 4 physical cores and 8 logical processors, about 15.7 GiB RAM and 64-bit Windows 11 Home. The battery reported discharging at 71% at the start, using the Balanced power plan. The Codespace reported an Intel Xeon Platinum 8573C, 2 logical CPUs, about 7.8 GiB RAM and Ubuntu 24.04.5 LTS; its hypervisor vendor was Microsoft. The exact hypervisor product was not confirmed. The laptop background workload was not fully controlled; cloud workloads may also vary.

Both runs used Python 3.13.14, pyca/cryptography 50.0.2 and OpenSSL 4.0.3. The Python builds and operating systems differ. The script's SHA-256 after normalizing line endings was `8e7709b65abba93be6d0faf0c05acd0ddb32194a559dcf8892e67a33e5623e41` in both environments. These are new measurements made on 3 December 2026; no earlier run files are included.

Each `raw.csv` has 8,063 timing records in 83 groups. Header, group identity, positive times, and complete run indices were checked. Warm-up run 0 is excluded from summaries; the other 100 runs (20 for RSA key generation) supply the medians and IQRs in the tables. These structural checks do not prove the absence of interference. Both environments include Python and library overhead.

| Operation | Laptop median (ms) | Codespace median (ms) |
|---|---:|---:|
| RSA-OAEP-7680 key generation | 20,700 | 8,110 |
| X25519 decapsulation | 0.134 | 0.0397 |
| ML-KEM-768 encapsulation | 0.172 | 0.0224 |
| RSA-PSS-7680 signing | 58.8 | 41.5 |
| Ed25519 signing | 0.0977 | 0.0371 |
| ML-DSA-65 signing | 1.68 | 0.624 |
| AES-128-GCM encryption, 1 MiB | 0.486 | 0.0992 |
| ChaCha20-Poly1305 encryption, 1 MiB | 1.24 | 0.325 |

These examples show faster medians in the Codespace, but the measured differences cannot be attributed to one cause: CPU, operating system, Python builds, power supply, scheduling and virtualization changed together. RSA-OAEP-7680 key generation showed large IQRs (about 20,000 ms on the laptop and 4,180 ms in the Codespace), so its median is especially variable. `results/comparison.csv` contains the complete paired medians and IQRs, and each run directory contains the required per-environment tables and plots.

The cloud setting is a Linux container on a remote VM. The assignment does not explicitly mention cloud VMs; confirm its acceptability with the lecturer. The script is adapted from the supplied example; review and attribute the source and assistance under the course's rules. Complete the report using the full tables and plots and your own understanding.
