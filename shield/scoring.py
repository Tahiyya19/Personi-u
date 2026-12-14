"""Impersonation scoring with reasons, confidence band and authorized-reuse registry.
Lead language only: the system never accuses a named person."""
import re
import unicodedata
from difflib import SequenceMatcher

W_FACE, W_NAME, W_HANDLE = 0.60, 0.25, 0.15
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "ο": "o", "ν": "v", "α": "a", "ı": "i", "ӏ": "l",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
}
NOISE_WORDS = {"official", "real", "fan", "page", "the", "mr", "ms", "dr"}
DEVANAGARI = re.compile("[ऀ-ॿ]")


def to_latin(s):
    """Devanagari -> Latin letters if the optional indic-transliteration package is installed."""
    if not DEVANAGARI.search(s):
        return s
    try:
        from indic_transliteration import sanscript
        return sanscript.transliterate(s, sanscript.DEVANAGARI, sanscript.ITRANS)
    except Exception:
        return s


def normalize_name(s):
    s = to_latin(s)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    s = "".join(HOMOGLYPHS.get(c, c) for c in s)
    toks = [t for t in re.split(r"[^a-z]+", s) if t and t not in NOISE_WORDS]
    return " ".join(toks)


def normalize_handle(s):
    s = s.lower().lstrip("@")
    s = "".join(HOMOGLYPHS.get(c, c) for c in s)
    s = re.sub(r"[^a-z]", "", s)
    for w in NOISE_WORDS:
        s = s.replace(w, "")
    return s


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def ratio(a, b):
    if not a and not b:
        return 1.0
    return 1.0 - levenshtein(a, b) / max(len(a), len(b))


def edit_distance_baseline(a, b):
    """Plain edit distance on the raw lower-cased strings (the baseline for name matching)."""
    return ratio(a.lower(), b.lower())


def name_similarity(a, b):
    na, nb = normalize_name(a), normalize_name(b)
    r1 = ratio(na, nb)
    r2 = ratio(" ".join(sorted(na.split())), " ".join(sorted(nb.split())))
    r3 = SequenceMatcher(None, na.replace(" ", ""), nb.replace(" ", "")).ratio()
    return max(r1, r2, r3)


def handle_similarity(a, b):
    return ratio(normalize_handle(a), normalize_handle(b))


def face_component(cosine, threshold):
    """1.0 at or above the level's threshold, falling to 0 at threshold-0.25."""
    return max(0.0, min(1.0, (cosine - (threshold - 0.25)) / 0.25))


def band(score):
    return "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"


LEADS = {
    "high": "Likely misuse of your likeness (high confidence). Review and decide.",
    "medium": "Possible misuse of your likeness (medium confidence). Needs your review.",
    "low": "No strong sign of misuse (low confidence).",
}


def score_case(victim_name, victim_handles, authorized_reuse, suspect_name, suspect_handle,
               cosine, threshold, use_registry=True):
    reasons = []
    reuse_norm = {normalize_handle(h) for h in authorized_reuse}
    if use_registry and normalize_handle(suspect_handle) in reuse_norm:
        return {"score": 0.0, "band": "low", "flag": False, "authorized_reuse": True,
                "lead": "This account is on your authorized-reuse list. No action needed.",
                "factors": [{"factor": "authorized reuse", "weight": 1.0, "value": 1.0,
                             "text": "Account is in your authorized-reuse registry, so the case stops here."}]}
    f = face_component(cosine, threshold)
    n = name_similarity(victim_name, suspect_name)
    h = max([handle_similarity(x, suspect_handle) for x in victim_handles] or [0.0])
    score = W_FACE * f + W_NAME * n + W_HANDLE * h
    b = band(score)
    factors = [
        {"factor": "face match", "weight": W_FACE, "value": round(f, 3),
         "text": f"Face similarity {cosine:.2f} against a threshold of {threshold:.2f} for this image quality."},
        {"factor": "name similarity", "weight": W_NAME, "value": round(n, 3),
         "text": f"'{suspect_name}' is {n:.0%} similar to '{victim_name}' after normalising look-alike characters."},
        {"factor": "handle similarity", "weight": W_HANDLE, "value": round(h, 3),
         "text": f"'{suspect_handle}' is {h:.0%} similar to your official handles."},
    ]
    return {"score": round(score, 4), "band": b, "flag": score >= 0.5, "authorized_reuse": False,
            "lead": LEADS[b], "factors": factors}
