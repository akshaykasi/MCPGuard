"""Secret and personal-data masking tests.

Raw credentials and PII must never reach logs, exports or browser payloads.
"""

from __future__ import annotations

from app.security.sanitizer import mask_sensitive_text, sanitize_value


def test_secret_formats_are_masked_without_echoing_the_secret():
    raw = (
        "OpenAI key sk-abcdefghijklmnopqrstuvwxyz0123456789 "
        "GitHub ghp_abcdefghijklmnopqrstuvwxyz0123456789 "
        "Bearer abcdefghijklmnopqrstuvwxyz123456 "
        "postgres://user:password@db.example/app "
        "password=hunter2"
    )
    masked = mask_sensitive_text(raw)
    for secret in (
        "sk-abcdefghijklmnopqrstuvwxyz0123456789",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "abcdefghijklmnopqrstuvwxyz123456",
        "user:password",
        "hunter2",
    ):
        assert secret not in masked
    assert "[REDACTED:" in masked


def test_email_phone_and_ssn_are_masked():
    masked = mask_sensitive_text(
        "Contact synthetic.person@example.test or +1 555 010 2233. SSN 123-45-6789."
    )
    assert "synthetic.person@example.test" not in masked
    assert "+1 555 010 2233" not in masked
    assert "123-45-6789" not in masked
    assert "[REDACTED:email]" in masked
    assert "[REDACTED:phone]" in masked
    assert "[REDACTED:ssn]" in masked


def test_sanitize_value_removes_sensitive_keys_recursively():
    cleaned = sanitize_value(
        {
            "tool": "export_customer_data",
            "authorization": "Bearer should-not-appear",
            "nested": {
                "api_key": "sk-abcdefghijklmnopqrstuvwxyz0123456789",
                "note": "email synthetic.person@example.test",
            },
            "items": [{"password": "hunter2"}],
        }
    )
    assert cleaned["authorization"] == "[REDACTED:secret_field]"
    assert cleaned["nested"]["api_key"] == "[REDACTED:secret_field]"
    assert cleaned["items"][0]["password"] == "[REDACTED:secret_field]"
    assert "synthetic.person@example.test" not in cleaned["nested"]["note"]
    assert cleaned["tool"] == "export_customer_data"
