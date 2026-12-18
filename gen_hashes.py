#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_hashes.py  —  ΦΑΣΗ 2, Βήμα 2
=================================
Παράγει ΕΝΑΝ hash ανά αλγόριθμο, στη μορφή που περιμένει το hashcat, ΜΕ ΤΙΣ
ΒΑΘΜΟΝΟΜΗΜΕΝΕΣ ΠΑΡΑΜΕΤΡΟΥΣ ΤΗΣ ΦΑΣΗΣ 1. Το hashcat διαβάζει τις παραμέτρους
(iterations / memory / cost) από μέσα στον hash, οπότε η επίθεση γίνεται στις
σωστές τιμές.

Βάλε αυτό το αρχείο ΜΕΣΑ στον φάκελο του hashcat (hashcat-8.1.0) και τρέξε:
    python gen_hashes.py
Θα δημιουργηθούν 4 αρχεία δίπλα στο hashcat.exe:
    hash_pbkdf2.txt  hash_bcrypt.txt  hash_scrypt.txt  hash_argon2.txt
"""

import base64
import hashlib
import os

import bcrypt
from argon2.low_level import hash_secret, Type

# ---- Βαθμονομημένες παράμετροι από τη Φάση 1 ----
PBKDF2_ITERS = 986_365
BCRYPT_COST  = 13
SCRYPT_N, SCRYPT_R, SCRYPT_P = 131_072, 8, 1          # N = 2^17
ARGON2_M_KIB, ARGON2_T, ARGON2_P = 512 * 1024, 5, 4   # 512 MiB, t=5, p=4

PASSWORD = b"thesis-benchmark-password"   # δοκιμαστικός κωδικός-στόχος
OUTDIR   = os.path.dirname(os.path.abspath(__file__))


def b64(b):
    return base64.b64encode(b).decode()


def write(name, content):
    path = os.path.join(OUTDIR, name)
    with open(path, "w") as f:
        f.write(content + "\n")
    print(f"  {name}")
    print(f"    {content}\n")


print("Παράγω hashes με τις παραμέτρους της Φάσης 1...\n")

# --- PBKDF2-HMAC-SHA256  (hashcat mode 10900): sha256:iters:b64salt:b64hash ---
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac("sha256", PASSWORD, salt, PBKDF2_ITERS, dklen=32)
write("hash_pbkdf2.txt", f"sha256:{PBKDF2_ITERS}:{b64(salt)}:{b64(dk)}")

# --- bcrypt (mode 3200): $2b$<cost>$... ---
bh = bcrypt.hashpw(PASSWORD, bcrypt.gensalt(BCRYPT_COST)).decode()
write("hash_bcrypt.txt", bh)

# --- scrypt (mode 8900): SCRYPT:N:r:p:b64salt:b64hash ---
salt = os.urandom(16)
required = 128 * SCRYPT_N * SCRYPT_R * SCRYPT_P
dk = hashlib.scrypt(PASSWORD, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                    maxmem=required * 2, dklen=32)
write("hash_scrypt.txt", f"SCRYPT:{SCRYPT_N}:{SCRYPT_R}:{SCRYPT_P}:{b64(salt)}:{b64(dk)}")

# --- Argon2id (mode 34000): κωδικοποιημένη PHC μορφή $argon2id$... ---
salt = os.urandom(16)
enc = hash_secret(PASSWORD, salt,
                  time_cost=ARGON2_T, memory_cost=ARGON2_M_KIB,
                  parallelism=ARGON2_P, hash_len=32, type=Type.ID).decode()
write("hash_argon2.txt", enc)

print("Έτοιμα! 4 αρχεία hash δημιουργήθηκαν δίπλα στο hashcat.exe.")
