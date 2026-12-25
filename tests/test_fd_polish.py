"""finding-details-polish: the five fixes and the supply-chain teaching texts."""

from __future__ import annotations

import re
from pathlib import Path

from assay.supply_chain.code import stage  # noqa: F401  (importing it registers every pack)
from assay.supply_chain.code.rules import FILE_RULES
from assay.supply_chain.policy.rules import RULES as POLICY_RULES
from assay.supply_chain.process import UNPINNED_ACTION, UNPINNED_IMAGE
from assay.tools.supply_chain import REMOVED_RULE
from assay.web.app import STATIC
from assay.web.i18n import UI
from assay.web.i18n_details import DETAILS_EN, DETAILS_PT
from assay.web.i18n_supply_chain import OTHERS, RULES, sc_slug
from tests.js_support import run_node


def test_polish_rules_behave() -> None:  # problems 1, 2, 3, 4, 5
    run_node("finding_details_polish.test.mjs", ".")


_RULE_LITERAL = re.compile(
    r"""["']((?:assay|dependency|unpinned)-[a-z0-9-]+|hash-mismatch|malicious-version-exists)["']"""
)
# string literals of those shapes in the supply-chain code that are not finding rule ids
_NOT_RULES = {"assay-composer-plugin", "assay-rules", "dependency-groups"}


def _rules_in_code() -> set[str]:
    """Every rule id the supply-chain code names, read from its source and its rule tables."""
    root = Path(__file__).resolve().parents[1] / "src" / "assay"
    files = [*(root / "supply_chain").rglob("*.py"), root / "tools" / "supply_chain.py"]
    rules = {m for f in files for m in _RULE_LITERAL.findall(f.read_text(encoding="utf-8"))}
    rules |= {rule.name for _, rule in FILE_RULES}
    rules |= set(POLICY_RULES) | {UNPINNED_ACTION, UNPINNED_IMAGE, REMOVED_RULE}
    return rules - _NOT_RULES


def test_every_rule_the_code_reports_has_teaching_text() -> None:
    assert _rules_in_code() == set(RULES)


def test_the_script_list_is_the_python_list() -> None:
    js = (STATIC / "finding-details-model.js").read_text(encoding="utf-8")
    block = js.split("export const SC_RULES = [")[1].split("];")[0]
    assert set(re.findall(r"'([^']+)'", block)) == set(RULES)


def test_each_rule_has_its_own_keys_in_both_languages() -> None:
    slugs = [sc_slug(rule) for rule in [*RULES, *OTHERS]]
    assert len(slugs) == len(set(slugs))
    for slug in slugs:
        for part in ("attack", "fix", "prevent"):
            key = f"td_sc_{slug}_{part}"
            for lang, table in (("en", DETAILS_EN), ("pt-BR", DETAILS_PT)):
                assert table[key].strip(), (lang, key)
                assert key in UI[lang]
                assert len(re.findall(r"[.;:)] |[.]$", table[key])) <= 8, key
    assert DETAILS_EN["td_sc_bidi_unicode_attack"] != DETAILS_PT["td_sc_bidi_unicode_attack"]


def _text(rule: str, part: str, lang: str = "en") -> str:
    table = DETAILS_EN if lang == "en" else DETAILS_PT
    return table[f"td_sc_{sc_slug(rule)}_{part}"]


def _all(rule: str, lang: str = "en") -> str:
    return " ".join(_text(rule, p, lang) for p in ("attack", "fix", "prevent"))


def test_a_new_rule_literal_without_text_fails() -> None:
    assert len(_rules_in_code()) >= 40
    assert not (_rules_in_code() - set(RULES))


def test_unicode_text_is_accurate_for_invisible_characters() -> None:
    for lang in ("en", "pt-BR"):
        for rule in ("assay-bidi-unicode", "assay-invisible-unicode"):
            text = _all(rule, lang)
            assert "CVE-2021-42574" in text
            assert "42694" not in text  # homoglyphs, not invisible characters
        assert "look the same" not in _all("assay-invisible-unicode", lang)
    # GuardDog's rule is "suspicious unicode characters": no homoglyph claim, no CVE
    for lang in ("en", "pt-BR"):
        guard = _all("guarddog-unicode", lang)
        assert "42694" not in guard and "homoglyph" not in guard.lower()
        assert "homóglifo" not in guard.lower()
    assert "suspicious Unicode characters" in _all("guarddog-unicode")


def test_composer_script_text_says_a_dependency_script_does_not_run() -> None:
    for rule in ("assay-composer-script-download-exec", "assay-composer-script-secret-read"):
        text = _all(rule)
        assert "root package" in text and "does not run" in text
        assert "run on the machine that installs" not in text
        assert "allow-plugins" in text  # the real risk named
        pt = _all(rule, "pt-BR")
        assert "raiz" in pt and "não roda" in pt
    # a plugin, unlike a script, does run once allowed
    assert "allow-plugins" in _all("assay-composer-plugin-download-exec")


def test_registry_situations_each_have_their_own_accurate_text() -> None:
    poison = "poisoned"
    for rule in ("dependency-deprecated", "dependency-stale", "dependency-yanked"):
        text = _all(rule)
        assert poison not in text and "typosquat" not in text
    assert "not an attack" in _text("dependency-deprecated", "attack")
    assert "not an attack" in _text("dependency-stale", "attack")
    assert "yank" in _text("dependency-yanked", "attack")
    assert "cooldown" in _text("dependency-recent-release", "attack")
    assert "removes it" in _text("assay-removed-from-registry", "attack")
    assert poison not in _all("assay-removed-from-registry")
    assert "--require-hashes" in _text("hash-mismatch", "prevent")
    assert "tampering" in _text("hash-mismatch", "attack")
    assert (
        len(
            {
                _text(r, "attack")
                for r in (
                    "dependency-deprecated",
                    "dependency-stale",
                    "dependency-yanked",
                    "dependency-recent-release",
                    "assay-removed-from-registry",
                    "hash-mismatch",
                )
            }
        )
        == 6
    )


def test_advisory_text_follows_the_id_prefix() -> None:
    mal, vuln = _all("advisory-mal"), _all("advisory-vuln")
    assert "malicious" in mal and "MAL-" in mal and "GitHub malware advisory" in mal
    assert "no fixed version" in mal
    assert "vulnerability" in vuln
    assert "malicios" in _all("advisory-mal", "pt-BR")


def test_a_ghsa_advisory_never_gives_an_all_clear_on_malware() -> None:
    # GitHub's advisory database has malware advisories and every type has a GHSA id, so the
    # GHSA/OSV text must send the reader to the advisory type and treat malware like MAL-
    for lang, words in (
        ("en", ("malware advisor", "type and summary", "every kind has a GHSA id", "malicious")),
        ("pt-BR", ("aviso de malware", "tipo e o resumo", "todo tipo tem um id GHSA", "maliciosa")),
    ):
        text = _all("advisory-vuln", lang)
        for word in words:
            assert word in text, (lang, word)
        assert "not a package written to do harm" not in text
        assert "ordinary vulnerability" not in text and "vulnerabilidade comum" not in text
        assert "rotate" in text or "rotacione" in text


def test_script_text_is_install_time_and_library_text_is_call_time() -> None:
    hooks = (
        "assay-pods-script-download-exec",
        "assay-nuget-script-download-exec",
        "assay-nuget-powershell-encoded",
        "assay-pub-build-hook-network-exec",
    )
    library = (
        "assay-jvm-download-exec",
        "assay-jvm-remote-classloader",
        "assay-jvm-define-class-decoded",
        "assay-pub-process-network-exec",
    )
    for rule in hooks:
        text = _text(rule, "attack")
        assert "before anyone has run the package's own code" in text
        assert "every install" not in text and "ordinary library source" not in text
        assert "a cada instalação" not in _text(rule, "attack", "pt-BR")
    for rule in library:
        text = _text(rule, "attack")
        assert "not an install hook" in text and "loads or calls that code" in text
        assert "before anyone has run" not in text and "on the machine that installs" not in text
        pt = _text(rule, "attack", "pt-BR")
        assert "não um hook de instalação" in pt and "antes de alguém" not in pt
        assert "ignore-scripts" not in _text(rule, "prevent")
    assert "preinstall, install and postinstall" in _text(
        "assay-pods-script-download-exec", "attack"
    )


def test_each_family_says_what_it_must_and_not_what_it_must_not() -> None:
    secret = _all("assay-pods-script-secret-read")
    assert "credential" in secret and "rotate" in secret
    assert "unpinned" not in secret and "typosquat" not in secret
    binary = _all("assay-executable-binary")
    assert "compiled program" in binary and "checksum" in binary
    assert "credential" not in binary.lower()
    hook = _all("assay-swift-unsafe-flags")
    assert "unsafeFlags" in hook and "other packages" in hook
    assert "unsafe" in hook and "downloads" not in hook
    exfil = _all("assay-exfil-discord-webhook")
    assert "webhook" in exfil and "treat it as malicious" in exfil
    assert "install scripts" not in _text("assay-exfil-discord-webhook", "attack")
    pin = _all("unpinned-action")
    assert "SHA" in pin and "malicious" not in pin.lower()
    assert "digest" in _all("unpinned-image") and "SHA" not in _text("unpinned-image", "attack")


def test_what_happened_for_supply_chain_lists_no_cause_that_may_not_apply() -> None:
    for table in (DETAILS_EN, DETAILS_PT):
        text = table["td_happened_supply_chain"].lower()
        for cause in (
            "unpinned",
            "known-bad",
            "runs on install",
            "sem versão fixa",
            "na instalação",
        ):
            assert cause not in text
        assert text.strip()


def test_guarddog_text_follows_guarddogs_rule_list() -> None:
    texts = {c: _all(f"guarddog-{c}") for c in ("unicode", "supply", "exfil", "exec", "identity")}
    assert "newly added" not in texts["supply"] and "dependência nova e arriscada" not in _all(
        "guarddog-supply", "pt-BR"
    )
    assert "bundled_binary" in texts["supply"] and "direct_url_dependency" in texts["supply"]
    assert "webhook" not in texts["exfil"]
    assert "setup.py" in texts["exec"]
    assert "typosquatting" in texts["identity"] and "disposable" in texts["identity"]
    assert "obfuscat" in _all("guarddog-obfuscation")
    for lang in ("en", "pt-BR"):
        assert "42694" not in _all("guarddog-unicode", lang)


def test_guarddog_text_is_softer_and_split_by_category() -> None:
    cats = ["unicode", "obfuscation", "exfil", "exec", "identity", "supply"]
    texts = {c: _all(f"guarddog-{c}") for c in cats}
    assert len(set(texts.values())) == len(cats)
    for text in texts.values():
        assert "replace the package" in text and "test or documentation" in text
        assert "lead, not proof" in text
    assert "td_sc_guarddog_test_note" in DETAILS_EN and "td_sc_guarddog_test_note" in DETAILS_PT


def test_no_rule_text_keeps_the_generic_review_line() -> None:
    for table in (DETAILS_EN, DETAILS_PT):
        for key, value in table.items():
            if key.startswith("td_sc_"):
                assert "revise o arquivo apontado" not in value
                assert "review the flagged file" not in value


def test_portuguese_uses_rotacione_for_credentials() -> None:
    joined = " ".join(v for k, v in DETAILS_PT.items() if k.startswith("td_sc_"))
    assert "rotacione" in joined.lower()
    assert not re.search(r"[Tt]roque (toda|todo|as|o que)", joined)
