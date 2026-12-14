import json
import numpy as np
from shield import crypto_util as cu, device, linking, scoring, tsa


def test_orthogonal_template_keeps_cosine():
    rng = np.random.default_rng(1)
    a, b = rng.normal(size=512), rng.normal(size=512)
    a, b = a / np.linalg.norm(a), b / np.linalg.norm(b)
    Q, _ = np.linalg.qr(rng.normal(size=(512, 512)))
    assert abs((Q @ a) @ (Q @ b) - a @ b) < 1e-9
    assert np.linalg.norm(Q @ a - a) > 0.5        # the stored template is not the raw embedding


def test_signature_roundtrip_and_tamper():
    k = cu.new_key()
    sig = cu.sign(k, b"hello")
    assert cu.verify(k.public_key(), sig, b"hello")
    assert not cu.verify(k.public_key(), sig, b"hellp")


def test_name_matching_beats_edit_distance_on_lookalikes():
    for fake in ["C0lin Pow3ll", "Сolin Powell", "colin powell official"]:
        assert scoring.name_similarity("Colin Powell", fake) > scoring.edit_distance_baseline("Colin Powell", fake) - 1e-9
    assert scoring.name_similarity("Colin Powell", "Colin Powell") == 1.0
    assert scoring.name_similarity("Colin Powell", "Maria Garcia") < 0.5


def test_authorized_reuse_overrides_score():
    r = scoring.score_case("Colin Powell", ["colin_powell"], ["brandx_official"], "Colin Powell x BrandX",
                           "BrandX_Official", 0.9, 0.4)
    assert r["authorized_reuse"] and not r["flag"]
    r2 = scoring.score_case("Colin Powell", ["colin_powell"], [], "Colin Powell", "colin_powell_official", 0.9, 0.4)
    assert r2["flag"] and r2["band"] == "high"
    assert "accus" not in r2["lead"].lower()


def test_linking_normalises_and_keeps_no_raw_values(tmp_path):
    s = linking.LinkStore(tmp_path / "l.sqlite", secret=b"k")
    s.add_case("A", "pay Rohit.K@OKICICI call +91 98765 43210")
    s.add_case("B", "phone 98765-43210")
    s.add_case("C", "phone 98765-43211")
    assert s.seen_elsewhere("A") and "B" in list(s.seen_elsewhere("A").values())[0]["seen_in_other_cases"]
    assert not s.seen_elsewhere("C")
    raw = (tmp_path / "l.sqlite").read_bytes()
    for v in (b"9876543210", b"98765", b"rohit.k", b"okicici"):
        assert v not in raw.lower()


def test_rfc3161_request_encoding_and_status():
    req = tsa.build_request(bytes.fromhex("aa" * 32), nonce=None, cert_req=True)
    assert req.startswith(bytes.fromhex("3039020101")) and bytes.fromhex("aa" * 32) in req
    granted = bytes.fromhex("3005300302" + "0100")      # TimeStampResp { PKIStatusInfo { status 0 } }
    assert tsa.response_status(granted) == 0
