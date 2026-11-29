import ast
import json
from pathlib import Path
import string
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import localization


class LocalizationTests(unittest.TestCase):
    def test_default_is_english(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(localization.load_language(folder), "en")

    def test_language_is_saved_and_loaded(self):
        with tempfile.TemporaryDirectory() as folder:
            localization.save_language("pt_BR", folder)
            self.assertEqual(localization.load_language(folder), "pt_BR")
            localization.save_language("es", folder)
            self.assertEqual(localization.load_language(folder), "es")

    def test_invalid_config_returns_english(self):
        with tempfile.TemporaryDirectory() as folder:
            target=localization.settings_file(folder)
            target.parent.mkdir()
            target.write_text(json.dumps({"language": "zz"}), encoding="utf-8")
            self.assertEqual(localization.load_language(folder), "en")

    def test_unsupported_language_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                localization.save_language("xx", folder)

    def test_every_language_has_same_keys_and_parameters(self):
        english=localization.STRINGS["en"]
        for language in localization.LANGUAGES:
            translations=localization.STRINGS[language]
            self.assertEqual(set(english), set(translations), language)
            for key, default in english.items():
                def variables(fmt):
                    return {field for _,field,_,_ in string.Formatter().parse(fmt) if field}
                self.assertEqual(variables(default), variables(translations[key]), (language,key))

    def test_translation_is_formatted(self):
        self.assertIn("5",localization.tr("pt_BR", "wifi_count",count=5))
        self.assertEqual(localization.tr("en","settings"),"Settings")

    def test_ui_only_uses_existing_translation_keys(self):
        source=(Path(__file__).resolve().parents[1]/"packetlens.py").read_text(encoding="utf-8")
        tree=ast.parse(source)
        static_keys=set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute) or node.func.attr!="t":
                continue
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value,str):
                static_keys.add(node.args[0].value)
        self.assertFalse(static_keys-set(localization.STRINGS["en"]))


if __name__ == "__main__":
    unittest.main()
