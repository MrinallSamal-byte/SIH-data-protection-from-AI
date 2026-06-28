"""
Structural validation tests for the MV3 browser extension.
No browser required — checks manifest, rules, and script correctness.
"""
import json
from pathlib import Path

EXT = Path(__file__).parent.parent


def test_manifest_is_mv3():
    manifest = json.loads((EXT / "manifest.json").read_text())
    assert manifest["manifest_version"] == 3


def test_manifest_has_declarative_net_request():
    manifest = json.loads((EXT / "manifest.json").read_text())
    assert "declarative_net_request" in manifest
    rule_resources = manifest["declarative_net_request"]["rule_resources"]
    assert len(rule_resources) >= 1
    assert rule_resources[0]["enabled"] is True


def test_manifest_has_content_scripts_on_allowed_sites():
    manifest = json.loads((EXT / "manifest.json").read_text())
    cs = manifest["content_scripts"]
    matches = cs[0]["matches"]
    assert any("openai.com" in m or "chatgpt.com" in m for m in matches)
    assert any("gemini.google.com" in m for m in matches)
    assert cs[0]["world"] == "MAIN"


def test_rules_json_valid_structure():
    rules = json.loads((EXT / "rules.json").read_text())
    assert isinstance(rules, list)
    assert len(rules) >= 1
    for rule in rules:
        assert "id" in rule
        assert rule["action"]["type"] in ("block", "redirect", "allow")
        assert "urlFilter" in rule["condition"]
        assert "main_frame" in rule["condition"]["resourceTypes"]


def test_rules_redirect_to_sanctioned_url():
    rules = json.loads((EXT / "rules.json").read_text())
    redirect_rules = [r for r in rules if r["action"]["type"] == "redirect"]
    assert len(redirect_rules) >= 1, "Must have at least one redirect rule"
    for r in redirect_rules:
        url = r["action"]["redirect"]["url"]
        assert "localhost" in url or "sanctioned" in url, \
            f"Redirect should point to sanctioned gateway, got {url}"


def test_content_script_has_detection_url():
    content = (EXT / "content.js").read_text(encoding="utf-8")
    assert "DETECTION_URL" in content
    assert "/detect" in content


def test_content_script_blocks_on_sensitive_data():
    content = (EXT / "content.js").read_text(encoding="utf-8")
    assert "BLOCK" in content or "stopImmediatePropagation" in content
    assert "showBanner" in content


def test_content_script_fails_open():
    """When detection service is unreachable, extension must not block the user."""
    content = (EXT / "content.js").read_text(encoding="utf-8")
    # Must have a catch/fallback that returns ALLOW
    assert "catch" in content
    assert "ALLOW" in content


def test_background_sets_sanctioned_url():
    bg = (EXT / "background.js").read_text()
    assert "sanctionedUrl" in bg
    assert "localhost:8001" in bg or "SANCTIONED_URL" in bg


def test_readme_documents_bypasses():
    readme = (EXT / "README.md").read_text()
    # Must document bypass limitations per spec
    assert "bypass" in readme.lower() or "Bypass" in readme
    assert any(w in readme for w in ["BYOD", "unmanaged", "Unmanaged", "mobile", "Mobile"])
