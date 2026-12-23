import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import blind_annotation as mod

CIC = {"Destination Port": 80, "Flow Duration": 62, "Total Fwd Packets": 1, "Total Backward Packets": 1,
       "Total Length of Fwd Packets": 2, "Total Length of Bwd Packets": 6, "SYN Flag Count": 0,
       "ACK Flag Count": 0, "RST Flag Count": 0, "PSH Flag Count": 1, "FIN Flag Count": 0,
       "incident_id": "INC-1", "Label": "PortScan"}


class SheetTest(unittest.TestCase):
    def setUp(self):
        ton = pd.DataFrame({"sample_id": [f"TON-S{i}" for i in range(20)],
                            "incident_description": [f"text {i}" for i in range(20)]})
        self.sheet, self.key = mod.build_sheet(ton, pd.DataFrame([CIC] * 5))

    def test_sheet_reveals_neither_answers_nor_origin(self):
        self.assertEqual(list(self.sheet.columns), ["item_id", "incident_description", *mod.BLANKS])
        self.assertTrue((self.sheet[mod.BLANKS] == "").all().all())
        text = " ".join(self.sheet.astype(str).to_numpy().ravel())
        for word in ["PortScan", "INC-", "TON-", "AGENTIC"]:
            self.assertNotIn(word, text)

    def test_key_links_every_item(self):
        self.assertEqual(self.sheet["item_id"].tolist(), self.key["item_id"].tolist())
        self.assertGreater((self.key["dataset"] != self.key["dataset"].shift()).sum(), 2)


class AgreementTest(unittest.TestCase):
    def data(self, human, system):
        ids = [f"A{i}" for i in range(len(human))]
        sheet = pd.DataFrame({"item_id": ids, "modality": human, "annotator_id": "P1"})
        key = pd.DataFrame({"item_id": ids, "dataset": "toniot", "incident_id": ids})
        decisions = {"toniot": pd.DataFrame({"incident_id": ids, "recommended_modality": system})}
        return sheet, key, decisions

    def test_known_agreement_and_kappa(self):
        L, A, G = mod.MODALITIES
        result = mod.agreement(*self.data([L, L, A, G], [L, A, A, G]))
        self.assertEqual(result["agreement"], 0.75)
        self.assertAlmostEqual(result["cohen_kappa"], 7 / 11, places=4)
        self.assertEqual(result["confusion_matrix"][0], [1, 1, 0])

    def test_blank_or_misspelled_labels_stop_the_evaluation(self):
        for bad in ["", "AGENT"]:
            with self.assertRaisesRegex(ValueError, "A1"):
                mod.agreement(*self.data(["LLM_CALL", bad], ["LLM_CALL", "LLM_CALL"]))


if __name__ == "__main__":
    unittest.main()
