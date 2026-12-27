import pytest

from warehouse_lens.pii import Masker, apply_masks, classify_column, plan_masks


@pytest.mark.parametrize(
    "col,cat",
    [
        ("email", "email"), ("customer_email", "email"), ("EmailAddress", "email"),
        ("phone", "phone"), ("mobile_number", "phone"), ("ssn", "ssn"), ("national_id", "ssn"),
        ("first_name", "name"), ("LastName", "name"), ("date_of_birth", "dob"), ("dob", "dob"),
        ("card_number", "card"), ("password_hash", "secret"), ("api_key", "secret"),
        ("ip_address", "ip"), ("street_address", "address"), ("passport_no", "passport"),
        ("latitude", "geo"),
    ],
)
def test_classify_positive(col, cat):
    assert classify_column(col) == cat


@pytest.mark.parametrize("col", ["order_id", "amount", "state", "status", "product_name", "zip_count", "shipping_fee", "single", "tint"])
def test_classify_negative(col):
    assert classify_column(col) is None


def test_partial_masks():
    m = Masker("partial")
    assert m.mask_value("ava.shah@example.com", "email") == "a***@example.com"
    assert m.mask_value("(555) 013-4455", "phone") == "***4455"
    assert m.mask_value("123-45-6789", "ssn") == "***6789"
    assert m.mask_value("Priya", "name") == "P***"
    assert m.mask_value("1990-04-02", "dob") == "1990-**-**"
    assert m.mask_value("hunter2", "secret") == "[REDACTED:secret]"
    assert m.mask_value(None, "email") is None


def test_hash_is_stable_and_redact_hides():
    h = Masker("hash")
    assert h.mask_value("a@b.co", "email") == h.mask_value("a@b.co", "email")
    assert h.mask_value("a@b.co", "email") != h.mask_value("c@b.co", "email")
    assert Masker("redact").mask_value("a@b.co", "email") == "[REDACTED:email]"
    assert Masker("off").mask_value("a@b.co", "email") == "a@b.co"


def test_value_scan_finds_pii_in_free_text():
    m = Masker("partial")
    text, cats = m.scrub_text("reach me at sam@example.com or 555-013-2222; card 4111 1111 1111 1111; ssn 123-45-6789")
    assert "sam@example.com" not in text and "4111 1111 1111 1111" not in text and "123-45-6789" not in text
    assert {"email", "phone", "card", "ssn"} <= cats


def test_value_scan_ignores_non_luhn_numbers():
    text, cats = Masker("partial").scrub_text("order 1234567890123 shipped")
    assert "1234567890123" in text and "card" not in cats


def test_plan_masks_by_name_source_and_lineage_and_allow():
    plan = plan_masks(
        ["email", "contact", "amount", "first_name"],
        {"contact": {"email"}, "amount": {"amount"}},
        {"email": "email", "first_name": "name"},
        allow={"first_name"},
    )
    assert plan == {0: "email", 1: "email"}


def test_apply_masks():
    rows, hit = apply_masks([["a@b.co", "note: c@d.io", 5]], {0: "email"}, Masker("partial"))
    assert rows == [["a***@b.co", "note: c***@d.io", 5]]
    assert hit == {"email"}
