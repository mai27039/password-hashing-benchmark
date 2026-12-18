#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
calibrate.py  —  ΦΑΣΗ 1
========================
Καλιμπράρισμα 4 αλγορίθμων password hashing (PBKDF2-HMAC-SHA256, bcrypt,
scrypt, Argon2id) ώστε ο ΧΡΟΝΟΣ ΕΠΑΛΗΘΕΥΣΗΣ του αμυνόμενου να πέφτει σε ένα
κοινό budget (εδώ 500 ms). Βγάζει πίνακα με τις παραμέτρους που πετυχαίνουν
τον στόχο και τον χρόνο που όντως μετρήθηκε.

Μεθοδολογία μέτρησης:
  - Κάθε χρόνος = ΔΙΑΜΕΣΟΣ από REPEATS μετρήσεις (ανθεκτική σε outliers).
  - Εύρεση παραμέτρων με BINARY SEARCH όπου ο χρόνος είναι μονότονος.
  - bcrypt / scrypt: διακριτά "κουμπιά" -> επιστρέφεται η πλησιέστερη τιμή.
  - Argon2id: μνήμη ΚΛΕΙΔΩΜΕΝΗ, μεταβάλλονται μόνο τα iterations (time_cost).

Εξαρτήσεις:
  pip install argon2-cffi bcrypt
  (PBKDF2 και scrypt έρχονται με το hashlib της Python, χωρίς εγκατάσταση)

ΠΡΙΝ ΤΡΕΞΕΙΣ (Windows, για αξιόπιστες μετρήσεις):
  - Power Plan -> High Performance (ή Ultimate Performance).
  - Κλείσε browser, Discord, ό,τι τρώει CPU.
  - Βάλε το μηχάνημα στην πρίζα (όχι μπαταρία).
  - Τρέξε 2-3 φορές· αν τα νούμερα διαφέρουν πολύ, κάτι τρέχει στο background.
"""

import hashlib
import statistics
import time
import platform
import os

import bcrypt
from argon2.low_level import hash_secret_raw, Type

# ----------------------------------------------------------------------------
# ΡΥΘΜΙΣΕΙΣ — άλλαξέ τες εδώ
# ----------------------------------------------------------------------------
TARGET_MS      = 500          # στόχος χρόνου επαλήθευσης (ms)
TOLERANCE_MS   = 25           # πόσο κοντά θεωρούμε "πετυχημένο" το PBKDF2/Argon2
REPEATS        = 25           # μετρήσεις ανά δοκιμή -> κρατάμε τη διάμεσο
WARMUP         = 3            # άσκοπες μετρήσεις στην αρχή (ζέσταμα cache/JIT)

# Argon2id: ΚΛΕΙΔΩΜΕΝΑ. Μεταβάλλεται μόνο το time_cost.
ARGON2_MEMORY_KIB   = 512 * 1024   # 512 MiB  (ρεαλιστικό για server 16 GB)
ARGON2_PARALLELISM  = 4            # 4 lanes (baseline RFC 9106)
ARGON2_HASH_LEN     = 32           # 256-bit tag

# Δοκιμαστικός κωδικός/salt — ίδια για όλους ώστε η σύγκριση να είναι δίκαιη
PASSWORD = b"correct horse battery staple"
SALT     = b"0123456789abcdef"      # 16 bytes

TARGET_S = TARGET_MS / 1000.0
TOL_S    = TOLERANCE_MS / 1000.0


# ----------------------------------------------------------------------------
# Βοηθητικά
# ----------------------------------------------------------------------------
def measure(fn):
    """Τρέχει την fn REPEATS φορές, επιστρέφει τη διάμεσο σε δευτερόλεπτα."""
    for _ in range(WARMUP):
        fn()
    samples = []
    for _ in range(REPEATS):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def fmt_ms(s):
    return f"{s * 1000:.1f} ms"


# ----------------------------------------------------------------------------
# Οι τέσσερις αλγόριθμοι — κάθε "run_*" κάνει ΜΙΑ επαλήθευση με δοσμένη παράμετρο
# ----------------------------------------------------------------------------
def run_pbkdf2(iterations):
    hashlib.pbkdf2_hmac("sha256", PASSWORD, SALT, iterations, dklen=32)


def run_bcrypt(cost):
    # bcrypt: ο κωδικός κόβεται στα 72 bytes — εδώ είμαστε εντός ορίου
    salt = bcrypt.gensalt(rounds=cost)
    bcrypt.hashpw(PASSWORD, salt)


def run_scrypt(n, r=8, p=1):
    # Απαιτούμενη μνήμη ~ 128 * N * r * p bytes· δίνουμε maxmem με περιθώριο
    required = 128 * n * r * p
    hashlib.scrypt(PASSWORD, salt=SALT, n=n, r=r, p=p,
                   maxmem=required * 2, dklen=32)


def run_argon2(time_cost):
    hash_secret_raw(
        secret=PASSWORD, salt=SALT,
        time_cost=time_cost,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )


# ----------------------------------------------------------------------------
# Binary search για συνεχή/μονότονη παράμετρο (PBKDF2 iterations, Argon2 t)
# ----------------------------------------------------------------------------
def binary_search_int(run_fn, lo, hi, label):
    """Βρίσκει ακέραια παράμετρο στο [lo, hi] που φέρνει τον χρόνο στο target."""
    print(f"\n[{label}] binary search στο εύρος [{lo}, {hi}] ...")
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        t = measure(lambda: run_fn(mid))
        print(f"    param={mid:<12} -> {fmt_ms(t)}")
        if best is None or abs(t - TARGET_S) < abs(best[1] - TARGET_S):
            best = (mid, t)
        if abs(t - TARGET_S) <= TOL_S:
            return mid, t
        if t < TARGET_S:
            lo = mid + 1
        else:
            hi = mid - 1
    return best  # το κοντινότερο που βρέθηκε


# ----------------------------------------------------------------------------
# Σάρωση διακριτών τιμών (bcrypt cost, scrypt N) -> επιστροφή πλησιέστερης
# ----------------------------------------------------------------------------
def sweep_discrete(run_fn, values, label):
    print(f"\n[{label}] σάρωση διακριτών τιμών ...")
    best = None
    for v in values:
        t = measure(lambda: run_fn(v))
        print(f"    param={v:<12} -> {fmt_ms(t)}")
        if best is None or abs(t - TARGET_S) < abs(best[1] - TARGET_S):
            best = (v, t)
        # Αν ξεπεράσαμε κατά πολύ τον στόχο, σταμάτα
        if t > TARGET_S * 2:
            break
    return best


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def main():
    print("=" * 64)
    print(f"ΚΑΛΙΜΠΡΑΡΙΣΜΑ  —  στόχος {TARGET_MS} ms  (±{TOLERANCE_MS} ms)")
    print(f"Επεξεργαστής: {platform.processor() or platform.machine()}")
    print(f"OS: {platform.system()} {platform.release()}  |  λογικοί πυρήνες: {os.cpu_count()}")
    print(f"Μετρήσεις/δοκιμή: {REPEATS} (διάμεσος), warmup: {WARMUP}")
    print("=" * 64)

    results = {}

    # --- PBKDF2: ένα κουμπί (iterations), συνεχές ---
    p, t = binary_search_int(run_pbkdf2, 10_000, 50_000_000, "PBKDF2-HMAC-SHA256")
    results["PBKDF2-HMAC-SHA256"] = (f"iterations={p:,}", t)

    # --- bcrypt: cost 8..18, λογαριθμικό (κάθε +1 διπλασιάζει) ---
    p, t = sweep_discrete(run_bcrypt, range(8, 19), "bcrypt")
    results["bcrypt"] = (f"cost={p}", t)

    # --- scrypt: N δύναμη του 2, r=8, p=1 ---
    n_values = [2 ** e for e in range(12, 22)]  # 2^12 .. 2^21
    p, t = sweep_discrete(run_scrypt, n_values, "scrypt (r=8, p=1)")
    exp = p.bit_length() - 1
    results["scrypt (r=8,p=1)"] = (f"N=2^{exp} ({p:,})", t)

    # --- Argon2id: μνήμη ΚΛΕΙΔΩΜΕΝΗ, μεταβάλλεται το time_cost ---
    p, t = binary_search_int(run_argon2, 1, 40, "Argon2id")
    mib = ARGON2_MEMORY_KIB // 1024
    results["Argon2id"] = (
        f"t={p}, m={mib} MiB, p={ARGON2_PARALLELISM}", t)

    # --- Τελικός πίνακας ---
    print("\n" + "=" * 64)
    print(f"{'Αλγόριθμος':<22} {'Παράμετροι':<30} {'Χρόνος':>10}")
    print("-" * 64)
    for name, (params, t) in results.items():
        print(f"{name:<22} {params:<30} {fmt_ms(t):>10}")
    print("=" * 64)
    print("\nΣημείωση: bcrypt/scrypt είναι διακριτά -> ο χρόνος ΔΕΝ πέφτει")
    print("ακριβώς στα", TARGET_MS, "ms. Κατέγραψε τον χρόνο που όντως μετρήθηκε")
    print("και χρησιμοποίησέ τον ως πραγματικό defender cost στα επόμενα βήματα.")


if __name__ == "__main__":
    main()
