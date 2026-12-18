# Password Hashing Benchmark — PBKDF2 · bcrypt · scrypt · Argon2id

Ποσοτική αποτίμηση της ανθεκτικότητας των τεσσάρων βασικών συναρτήσεων κατακερματισμού κωδικών πρόσβασης σε **offline επιθέσεις μαντεψιάς**, υπό **σταθερό κόστος επαλήθευσης**.

> Μεταπτυχιακή εργασία — Κρυπτογραφικά Πρωτόκολλα και Εφαρμογές, Πανεπιστήμιο Μακεδονίας
> Κυριαζόπουλος Αθανάσιος (mai27039)

## Το ερώτημα

Ένας server αντέχει ~0,5 δευτερόλεπτα ανά login. Με το **ίδιο** αυτό budget χρόνου, πόση πραγματική προστασία αγοράζει κάθε συνάρτηση απέναντι σε έναν επιτιθέμενο με κάρτα γραφικών;

## Μεθοδολογία — τρεις φάσεις

1. **Βαθμονόμηση** (`calibrate.py`): ρύθμιση και των 4 συναρτήσεων στο ίδιο κόστος επαλήθευσης (~500 ms) στη CPU.
2. **Επίθεση σε GPU** (`gen_hashes.py` + hashcat): μέτρηση της ταχύτητας επίθεσης στις βαθμονομημένες παραμέτρους.
3. **Ανάλυση RockYou** (`analyze.py`): συνδυασμός με την πραγματική κατανομή 32,6 εκατ. λογαριασμών → ποσοστό παραβίασης & χρόνος.

## Κεντρικά ευρήματα

| | |
|---|---|
| **~60×** | πιο αργός ο επιτιθέμενος με Argon2id απ' ό,τι με PBKDF2, στο ίδιο κόστος |
| **bcrypt > scrypt** | το bcrypt αντιστάθηκε καλύτερα — «memory-hard» ≠ πάντα ανθεκτικότερο |
| **2 εικασίες** | αρκούν για το 1% των λογαριασμών — το hashing αγοράζει χρόνο, δεν σώζει αδύναμο κωδικό |

![Ποσοστό λογαριασμών που σπάνε με τον χρόνο](chart_time.png)

![Κατανομή RockYou](chart_distribution.png)

## Πώς τρέχει

**Φάση 1 — Βαθμονόμηση (CPU)**
```bash
pip install argon2-cffi bcrypt
python calibrate.py
```

**Φάση 2 — Επίθεση (GPU, hashcat 8.1.0)**
```bash
python gen_hashes.py
hashcat -m 10900 -a 3 hash_pbkdf2.txt ?a?a?a?a?a?a?a --runtime 60
hashcat -m 3200  -a 3 hash_bcrypt.txt ?a?a?a?a?a?a?a --runtime 60
hashcat -m 8900  -a 3 hash_scrypt.txt ?a?a?a?a?a?a?a --runtime 60
hashcat -m 34000 -a 3 hash_argon2.txt ?a?a?a?a?a?a?a --runtime 60
```

**Φάση 3 — Ανάλυση (RockYou)**
```bash
pip install numpy matplotlib
python analyze.py   # χρειάζεται το rockyou-withcount.txt στον ίδιο φάκελο
```

## Πειραματική διάταξη

- **CPU:** Intel Haswell, 8 λογικοί πυρήνες
- **GPU:** NVIDIA GeForce GTX 1070, 8 GB
- **OS:** Windows 10 · **hashcat** 8.1.0 (OpenCL)
- **Dataset:** RockYou withcount — 14.344.391 μοναδικοί κωδικοί / 32.603.388 λογαριασμοί

## Αρχεία

| Αρχείο | Περιγραφή |
|---|---|
| `calibrate.py` | Φάση 1 — βαθμονόμηση στο κοινό κόστος |
| `gen_hashes.py` | Φάση 2 — παραγωγή hashes για το hashcat |
| `analyze.py` | Φάση 3 — ανάλυση RockYou & γραφήματα |
| `phase1-calibration.md` | Αποτελέσματα Φάσης 1 (Πίνακας 1) |
| `phase2-gpu-attack.md` | Αποτελέσματα Φάσης 2 (Πίνακας 2) |
| `phase3-rockyou-analysis.md` | Αποτελέσματα Φάσης 3 (πίνακες, μετρικές) |
| `chart_time.png`, `chart_distribution.png` | Τα γραφήματα |

## Σημείωση

Το `rockyou-withcount.txt` (~243 MB, δημόσιο dataset) δεν περιλαμβάνεται. Κατεβαίνει από το [SecLists](https://github.com/danielmiessler/SecLists) → `Passwords/Leaked-Databases/`.
