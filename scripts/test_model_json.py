#!/usr/bin/env python3
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL = json.loads((ROOT / "formal" / "Bomsmith" / "Generated" / "model.json").read_text())
CONTEXT = json.loads((ROOT / "spec-sources" / "spdx-context.jsonld").read_text())["@context"]
TERMS = "https://spdx.org/rdf/3.0.1/terms/"
INDIVIDUALS = {TERMS + "Core/" + name for name in ("NoAssertionElement", "NoneElement", "SpdxOrganization")}


def context_terms_by_iri():
    names = {}
    for name, definition in CONTEXT.items():
        iri = definition if isinstance(definition, str) else definition["@id"]
        if iri.startswith(tuple(f"{TERMS}{profile}/" for profile in MODEL["profiles"])):
            names[iri] = name
    return names


class ModelJson(unittest.TestCase):
    def test_the_profiles(self):
        self.assertEqual(MODEL["profiles"], ["Core", "Software", "SimpleLicensing", "Extension", "Security"])

    def test_the_model_holds_every_term_of_the_context(self):
        classes = {c["iri"] for c in MODEL["classes"]}
        properties = {p["iri"] for p in MODEL["properties"]}
        self.assertEqual(classes | properties | MODEL["vocabularies"].keys() | INDIVIDUALS,
                         context_terms_by_iri().keys())

    def test_a_class_has_the_name_of_the_context(self):
        names = context_terms_by_iri()
        self.assertEqual({c["iri"]: c["name"] for c in MODEL["classes"]},
                         {c["iri"]: names[c["iri"]] for c in MODEL["classes"]})

    def test_the_shapes_allow_the_members_of_the_vocabulary(self):
        for shape in (s for c in MODEL["classes"] for s in c["shapes"] if s["in"]):
            with self.subTest(shape["path"]):
                self.assertEqual(sorted(shape["in"]), sorted(MODEL["vocabularies"][shape["class"]]))


if __name__ == "__main__":
    unittest.main()
