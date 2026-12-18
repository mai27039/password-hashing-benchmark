#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze.py  —  ΦΑΣΗ 3
======================
Διαβάζει το rockyou-withcount.txt (πλήθος + κωδικός ανά γραμμή), υπολογίζει
την πραγματική κατανομή κωδικών και τις θεωρητικές μετρικές (guesswork G1,
εντροπία Shannon H1, α-partial-guesswork b_alpha), και τις ΣΥΝΔΥΑΖΕΙ με τις
ταχύτητες επίθεσης της Φάσης 2 για να απαντήσει:
  - τι % λογαριασμών σπάει κάθε αλγόριθμος σε 1 λεπτό / 1 ώρα / 1 μέρα / 30 μέρες
  - πόσο χρόνο θέλει κάθε αλγόριθμος για να σπάσει 10% / 50% / 90% των λογαριασμών

Παράγει:
  - phase3_summary.txt  (όλοι οι πίνακες και οι μετρικές — στείλ' το μου)
  - phase3_curve.csv     (δεδομένα καμπύλης — μικρό, στείλ' το μου αν θες πιο ωραία γραφήματα)
  - chart_distribution.png  (κάλυψη λογαριασμών vs αριθμός μαντεψιών)
  - chart_time.png          (% λογαριασμών που σπάνε vs χρόνος επίθεσης)

Εξαρτήσεις:
  pip install numpy matplotlib

Τρέξε μέσα στον φάκελο ΠΑΜΑΚ (εκεί που είναι το rockyou-withcount.txt):
  python analyze.py
"""

import csv
import math
import os

import numpy as np
import matplotlib
matplotlib.use("Agg")  # δεν χρειάζεται παράθυρο
import matplotlib.pyplot as plt

# ----------------------------------------------------------------------------
# ΡΥΘΜΙΣΕΙΣ
# ----------------------------------------------------------------------------
INPUT = "rockyou-withcount.txt"   # στον ίδιο φάκελο
OUTDIR = os.path.dirname(os.path.abspath(__file__))

# Ταχύτητες επίθεσης από τη Φάση 2 (GTX 1070, H/s), στις βαθμονομημένες παραμέτρους
ATTACK_HS = {
    "PBKDF2-HMAC-SHA256":  911,
    "scrypt (128 MiB)":    131,
    "bcrypt (cost 13)":     66,
    "Argon2id (512 MiB)":   15,
}

# Χρονικά σημεία ενδιαφέροντος (δευτερόλεπτα)
TIME_POINTS = {
    "1 λεπτό":  60,
    "1 ώρα":    3600,
    "1 μέρα":   86400,
    "30 μέρες": 30 * 86400,
    "1 έτος":   365 * 86400,
}

# Ποσοστά-στόχοι για "χρόνο μέχρι να σπάσει X%"
ALPHA_TARGETS = [0.10, 0.25, 0.50, 0.75, 0.90]


# ----------------------------------------------------------------------------
# Βοηθητικά
# ----------------------------------------------------------------------------
def human_time(seconds):
    """Μετατρέπει δευτερόλεπτα σε ευανάγνωστη μορφή."""
    if seconds < 1:
        return f"{seconds*1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} δευτ."
    if seconds < 3600:
        return f"{seconds/60:.1f} λεπτά"
    if seconds < 86400:
        return f"{seconds/3600:.1f} ώρες"
    if seconds < 365*86400:
        return f"{seconds/86400:.1f} μέρες"
    return f"{seconds/(365*86400):.1f} έτη"


def load_counts(path):
    """Διαβάζει το withcount αρχείο, επιστρέφει πίνακα από πλήθη (φθίνουσα σειρά).
    Κρατάμε ΜΟΝΟ το πλήθος (πρώτο token) — δεν χρειαζόμαστε το κείμενο του κωδικού,
    και έτσι αποφεύγουμε προβλήματα κωδικοποίησης χαρακτήρων."""
    counts = []
    with open(path, "r", encoding="latin-1", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            tok = line.split(None, 1)
            try:
                counts.append(int(tok[0]))
            except (ValueError, IndexError):
                continue
    arr = np.array(counts, dtype=np.int64)
    arr.sort()
    return arr[::-1]  # φθίνουσα


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def main():
    path = os.path.join(OUTDIR, INPUT)
    if not os.path.exists(path):
        print(f"ΔΕΝ βρέθηκε το {INPUT} στον φάκελο αυτόν.")
        print("Βάλε το analyze.py στον ίδιο φάκελο με το rockyou-withcount.txt.")
        return

    print("Διαβάζω το rockyou-withcount.txt ... (λίγα δευτερόλεπτα)")
    counts = load_counts(path)
    N = len(counts)                      # πλήθος μοναδικών κωδικών
    total = int(counts.sum())            # συνολικοί λογαριασμοί
    q = counts / total                   # πιθανότητες q_i (φθίνουσες)
    cum = np.cumsum(counts) / total      # αθροιστική κάλυψη λογαριασμών (top-i)

    # ----- Θεωρητικές μετρικές (§11.5) -----
    H1 = float(-np.sum(q * np.log2(q)))                 # εντροπία Shannon (bits)
    ranks = np.arange(1, N + 1, dtype=np.float64)
    G1 = float(np.sum(ranks * q))                        # guesswork (αναμ. μαντεψιές)

    def b_alpha(alpha):
        # ελάχιστο b ώστε cum[b-1] >= alpha
        idx = int(np.searchsorted(cum, alpha, side="left"))
        return min(idx + 1, N)

    # ----- Υπολογισμός κάλυψης σε δοσμένο αριθμό μαντεψιών -----
    def coverage_at_guesses(g):
        g = int(g)
        if g <= 0:
            return 0.0
        if g >= N:
            return float(cum[-1])
        return float(cum[g - 1])

    # ----- Γραφή summary -----
    lines = []
    def out(s=""):
        print(s)
        lines.append(s)

    out("=" * 70)
    out("ΦΑΣΗ 3 — ΑΝΑΛΥΣΗ RockYou ΚΑΙ ΣΥΝΔΥΑΣΜΟΣ ΜΕ ΤΙΣ ΤΑΧΥΤΗΤΕΣ ΕΠΙΘΕΣΗΣ")
    out("=" * 70)
    out(f"Μοναδικοί κωδικοί (N)       : {N:,}")
    out(f"Συνολικοί λογαριασμοί       : {total:,}")
    out(f"Πιο δημοφιλής κωδικός       : {counts[0]:,} φορές  ({q[0]*100:.3f}% των λογαριασμών)")
    out(f"Μοναδικοί (count==1)        : {int(np.sum(counts==1)):,}")
    out("")
    out("--- Θεωρητικές μετρικές (κεφ. 11.5) ---")
    out(f"Εντροπία Shannon H1         : {H1:.2f} bits")
    out(f"Guesswork G1 (αναμ. μαντ.)  : {G1:,.0f}  (lg G1 = {math.log2(G1):.1f} bits)")
    out("")
    out("α-partial-guesswork b_alpha (πόσες μαντεψιές για κάλυψη α των λογαριασμών):")
    for a in [0.01, 0.05, 0.10, 0.25, 0.50, 0.75, 0.90]:
        b = b_alpha(a)
        out(f"   b_{a:<4} = {b:>12,}  μαντεψιές  (lg = {math.log2(b):.1f} bits)")
    out("")
    out("ΠΑΡΑΤΗΡΗΣΗ: Η εντροπία/guesswork φαίνονται 'μεγάλα', όμως το b_alpha για")
    out("μικρά α είναι ΕΛΑΧΙΣΤΟ — ακριβώς η θέση του §11.5: οι μέσοι όροι κρύβουν")
    out("το ότι ο βέλτιστος επιτιθέμενος πετυχαίνει πολύ γρήγορα στην αρχή.")
    out("")

    # ----- ΠΙΝΑΚΑΣ A: % λογαριασμών που σπάνε εντός χρόνου T -----
    out("=" * 70)
    out("ΠΙΝΑΚΑΣ A — % λογαριασμών που σπάει ο επιτιθέμενος εντός χρόνου")
    out("=" * 70)
    header = f"{'Αλγόριθμος':<22}" + "".join(f"{k:>11}" for k in TIME_POINTS)
    out(header)
    out("-" * 70)
    table_a = {}
    for algo, hs in ATTACK_HS.items():
        row = {}
        cells = ""
        for label, t in TIME_POINTS.items():
            cov = coverage_at_guesses(hs * t) * 100
            row[label] = cov
            cells += f"{cov:>10.1f}%"
        table_a[algo] = row
        out(f"{algo:<22}{cells}")
    out("")

    # ----- ΠΙΝΑΚΑΣ B: χρόνος για να σπάσει X% -----
    out("=" * 70)
    out("ΠΙΝΑΚΑΣ B — χρόνος μέχρι να σπάσει X% των λογαριασμών")
    out("=" * 70)
    header = f"{'Αλγόριθμος':<22}" + "".join(f"{int(a*100):>11}%" for a in ALPHA_TARGETS)
    out(header)
    out("-" * 70)
    table_b = {}
    for algo, hs in ATTACK_HS.items():
        row = {}
        cells = ""
        for a in ALPHA_TARGETS:
            b = b_alpha(a)
            secs = b / hs
            row[a] = secs
            cells += f"{human_time(secs):>12}"
        table_b[algo] = row
        out(f"{algo:<22}{cells}")
    out("")
    out("Σημείωση: μοντέλο στοχευμένης offline επίθεσης σε ΕΝΑΝ κλεμμένο hash με")
    out("salt, με όλη τη GPU. Βέλτιστη σειρά μαντεψιών (πιο δημοφιλείς πρώτα).")
    out("=" * 70)

    # Αποθήκευση summary
    with open(os.path.join(OUTDIR, "phase3_summary.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # ----- CSV καμπύλης (log-spaced σημεία) για γραφήματα -----
    gs = np.unique(np.logspace(0, math.log10(N), 300).astype(np.int64))
    with open(os.path.join(OUTDIR, "phase3_curve.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["guesses", "coverage_percent"])
        for g in gs:
            w.writerow([int(g), coverage_at_guesses(g) * 100])

    # ========================================================================
    # ΓΡΑΦΗΜΑ 1: κάλυψη λογαριασμών vs αριθμός μαντεψιών
    # ========================================================================
    plt.figure(figsize=(9, 5.5))
    plt.semilogx(gs, [coverage_at_guesses(g) * 100 for g in gs],
                 color="#1f3a5f", lw=2.2)
    colors = {"PBKDF2-HMAC-SHA256": "#c0392b", "scrypt (128 MiB)": "#e67e22",
              "bcrypt (cost 13)": "#27ae60", "Argon2id (512 MiB)": "#2980b9"}
    for algo, hs in ATTACK_HS.items():
        g_day = hs * 86400
        if g_day < N:
            plt.axvline(g_day, color=colors[algo], ls="--", lw=1.3, alpha=0.8)
            plt.text(g_day, 5, f" {algo}\n (σε 1 μέρα)", rotation=90,
                     va="bottom", ha="right", fontsize=7.5, color=colors[algo])
    plt.xlabel("Αριθμός μαντεψιών (λογαριθμική κλίμακα)")
    plt.ylabel("% λογαριασμών που σπάνε")
    plt.title("Κατανομή RockYou: κάλυψη λογαριασμών ανά αριθμό μαντεψιών\n"
              "(κάθετες = πόσες μαντεψιές προλαβαίνει κάθε αλγόριθμος σε 1 μέρα)")
    plt.grid(True, which="both", ls=":", alpha=0.4)
    plt.ylim(0, 100)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTDIR, "chart_distribution.png"), dpi=150)
    plt.close()

    # ========================================================================
    # ΓΡΑΦΗΜΑ 2: % λογαριασμών που σπάνε vs χρόνος επίθεσης (4 καμπύλες)
    # ========================================================================
    times = np.logspace(0, math.log10(365 * 86400), 250)  # 1s -> 1 έτος
    plt.figure(figsize=(9, 5.5))
    for algo, hs in ATTACK_HS.items():
        cov = [coverage_at_guesses(hs * t) * 100 for t in times]
        plt.semilogx(times, cov, lw=2.2, color=colors[algo], label=algo)
    for label, t in [("1 λεπτό", 60), ("1 ώρα", 3600), ("1 μέρα", 86400),
                     ("30 μέρες", 30*86400)]:
        plt.axvline(t, color="gray", ls=":", lw=1, alpha=0.6)
        plt.text(t, 101, label, rotation=0, ha="center", va="bottom", fontsize=7.5)
    plt.xlabel("Χρόνος επίθεσης (λογαριθμική κλίμακα, δευτερόλεπτα)")
    plt.ylabel("% λογαριασμών που σπάνε")
    plt.title("Ανθεκτικότητα ανά αλγόριθμο: % λογαριασμών που σπάνε με τον χρόνο\n"
              "(ίδιο κόστος ~0,5 s για τον server — RockYou, GTX 1070)")
    plt.legend(loc="lower right", fontsize=9)
    plt.grid(True, which="both", ls=":", alpha=0.4)
    plt.ylim(0, 105)
    plt.tight_layout()
    plt.savefig(os.path.join(OUTDIR, "chart_time.png"), dpi=150)
    plt.close()

    print("\nΈτοιμα! Δημιουργήθηκαν:")
    print("  phase3_summary.txt      <-- στείλ' το μου (όλοι οι πίνακες)")
    print("  phase3_curve.csv        <-- μικρό, στείλ' το μου για πιο ωραία γραφήματα")
    print("  chart_distribution.png  <-- γράφημα 1")
    print("  chart_time.png          <-- γράφημα 2")


if __name__ == "__main__":
    main()
