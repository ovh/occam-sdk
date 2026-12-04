"""occam.tdx_measurement against the vectors occam_shared::tdx_td_measurement
carries - computed with hashlib and checked with openssl, outside both - and
against a real Xeon 6527P quote (version 4) and a genuine
version-5 quote published by go-tdx-guest (TDX 1.5)."""

import pathlib

import pytest

from occam import tdx_measurement as tm

VECTOR_DIR = pathlib.Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

GNR_QUOTE = VECTOR_DIR / "tdx-quote-v4-gnr-6527p.dat"
# Body type 3, a TD report 1.5: the descriptor moves every register six bytes.
# Its values are those of tests/fixtures/intel/v5/manifest.json, read
# by two Python scripts written apart from this module.
V5_QUOTE = VECTOR_DIR / "tdx-quote-v5-emr.dat"

COUNTING = "9a077a340094598827830442c5a77d52fe5cd38ecad208d2c72472e954164ec76e52f0ecaa2fc381ae0a2539207d4387"
GNR = {
    "mrtd": "261f1a73c95b64d89aaea387d6e4a361875394531bd52c61ab7cd1d897ef9356f080707158bbeebdd30b6127374e48d7",
    "rtmr0": "59a28f4f679febfb7f1c4e29301442df9f6ed1afe137cbc553ef1926a8dc3b04569c6bf2361252b8dbbb1949bb663b0f",
    "rtmr1": "23d0103edd85d2e3b954f1bd44dc93426631504b660790b6484252ba9c4b2afb0e31d81c04508bf6acdef7578ee2701d",
    "rtmr2": "f81bf24261aa86d9bca3eb72c612c1ddd276acd25ea285c64c72da821008b75fa37c5adca8845526eb2dae9230961d96",
}
GNR_TD = "05e849fd9c669759824dec781d9a63254e1bde4dba49a9bc329555ef0604c6288ba02a5058848894aa56e4dd32e4073a"
V5 = {
    "mrtd": "7348651a34b2d2d3462822e3a750ec6110125f36757c78480bbfc69cc0d21fb001a1ced3ee19747dda8f750c3bc8f876",
    "rtmr0": "5c8daf76063a71ac8fcef4067564661fc682ed7944c7a5d21dbbced02f61ceff4ba0678c6aef3bdae8cbc614cec24619",
    "rtmr1": "463acaace1b6e97c76e92e41fe312aa66f3fd4dad60ec7acf169859db0343e3d1e591646795cdc80fbc0ca5f7041d253",
    "rtmr2": "6369b9c9a3b791ebcbdc5a0bb9536cfb57f50df2b393b33c8b29616d3568baa61f4b59dc6092e31ea8764bcbdfc69f20",
}
V5_TD = "701a99e02d057210ea369b90b0720b42fd9ad5f0ff8ace020446631293b82db2c53a82528a18ab07f2c68edef2d32500"


def test_the_counting_vector():
    seq = bytes(range(192))
    assert tm.td_measurement(seq[0:48], seq[48:96], seq[96:144], seq[144:192]) == COUNTING


def test_the_xeon_6527p_vector_and_its_quote():
    assert tm.td_measurement(GNR["mrtd"], GNR["rtmr0"], GNR["rtmr1"], GNR["rtmr2"]) == GNR_TD
    regs = tm.registers_from_quote(GNR_QUOTE.read_bytes())
    assert {k: regs[k] for k in GNR} == GNR
    assert regs["rtmr3"] == "00" * 48
    assert tm.td_measurement_from_quote(GNR_QUOTE.read_bytes()) == GNR_TD
    assert GNR_TD != GNR["mrtd"], "not the MRTD alone"


def test_a_register_of_the_wrong_length_is_refused():
    with pytest.raises(ValueError, match="rtmr1 is 32 bytes"):
        tm.td_measurement(GNR["mrtd"], GNR["rtmr0"], "00" * 32, GNR["rtmr2"])
    with pytest.raises(ValueError, match="not a TDX quote v4 or v5"):
        tm.registers_from_quote(b"\x03\x00" + bytes(1000))
    with pytest.raises(ValueError, match="shorter than its TD report"):
        tm.registers_from_quote(GNR_QUOTE.read_bytes()[:500])


def test_a_version_5_quote_is_read_after_its_body_descriptor():
    quote = V5_QUOTE.read_bytes()
    regs = tm.registers_from_quote(quote)
    assert {k: regs[k] for k in V5} == V5
    assert regs["rtmr3"] == "00" * 48
    assert tm.td_measurement_from_quote(quote) == V5_TD
    # Read without the descriptor, every register would be six bytes early.
    assert quote[48 + 136:48 + 184].hex() != V5["mrtd"]


def _described(quote: bytes, version: int, body_type: int, size: int) -> bytes:
    """``quote`` with another version and body descriptor."""
    return (version.to_bytes(2, "little") + quote[2:48] + body_type.to_bytes(2, "little")
            + size.to_bytes(4, "little") + quote[54:])


@pytest.mark.parametrize(("body_type", "size"), [
    (2, 584),  # a TD report 1.0 in a version-5 envelope, which the verifier refuses
    (2, 648),
    (4, 885),  # a TD report 1.5 Ex: no genuine quote of it was found
    (3, 584),  # type 3 of another size
    (1, 384),  # an SGX enclave report
])
def test_a_version_5_body_the_verifier_does_not_read_is_refused(body_type, size):
    quote = _described(V5_QUOTE.read_bytes(), 5, body_type, size)
    with pytest.raises(ValueError, match=f"body type {body_type} of {size} bytes"):
        tm.registers_from_quote(quote)


def test_a_version_4_quote_relabelled_5_or_6_is_refused():
    v4 = GNR_QUOTE.read_bytes()
    # Relabelled 5, its TEE_TCB_SVN reads as a descriptor: type 0x0309, 8 bytes.
    with pytest.raises(ValueError, match="body type 777 of 8 bytes"):
        tm.registers_from_quote(b"\x05\x00" + v4[2:])
    with pytest.raises(ValueError, match="not a TDX quote v4 or v5"):
        tm.registers_from_quote(b"\x06\x00" + v4[2:])


def test_claims_agree_only_when_the_measurement_is_the_registers_digest():
    cpu = {"tee": "TDX", "measurement": GNR_TD, "tdx": dict(GNR, rtmr3="00" * 48)}
    assert tm.claims_agree(cpu)
    assert not tm.claims_agree(dict(cpu, measurement=GNR["mrtd"]))
    assert not tm.claims_agree(dict(cpu, tdx=dict(cpu["tdx"], rtmr1="00" * 48)))
    assert not tm.claims_agree({"tee": "SEV_SNP", "measurement": GNR_TD})
    assert not tm.claims_agree(dict(cpu, tdx={"mrtd": 7}))
