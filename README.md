# CyberSTRIDE

Recommends an AI execution modality (LLM_CALL, AI_ASSISTANT or AGENTIC_AI) for a security incident from
five complexity scores, with separate controls for input trust, action risk, human approval, evidence
review and audit.

**Status: complete, not independently validated (23 December 2026).** The accuracy of its recommendations is
unknown.

Results and limitations: [docs/results_v2.md](docs/results_v2.md)

## Set up

Developed with Python 3.14 on Windows:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

The datasets are not in the repository because of their size. The Zeek example and the tests work without
them. To rerun the TON_IoT steps, put `Network_dataset_1.csv` to `Network_dataset_5.csv` in
`TON_IoT/Processed_Network_dataset/`. Older `archive` copies and the blind annotation key are also kept out.

## Get recommendations from Zeek logs

```powershell
.venv\Scripts\python.exe src\recommend_from_zeek.py examples\zeek_logs
```

Replace the folder with your own saved logs. Details and cautions: [docs/zeek_logs.md](docs/zeek_logs.md)

## Run the v2 pipeline

From the project folder, in this order:

```powershell
.venv\Scripts\python.exe src\discover_toniot_activity_windows.py
.venv\Scripts\python.exe src\select_toniot_activity_sample.py
.venv\Scripts\python.exe src\describe_toniot_activity_sample.py
.venv\Scripts\python.exe src\score_evidence_based.py
.venv\Scripts\python.exe src\evaluate_robustness_v2.py
.venv\Scripts\python.exe -m unittest discover -s tests
```

Existing outputs are copied to an `archive` folder before being replaced. Results go to
`data/cyberstride/v2/`. The CIC-IDS2017 step reads the v1 pilot file `annotation_modality.csv`.

Several older scripts in `src` run as soon as they are imported and overwrite their outputs, including
`synthetic_input_trust_tests.py`. Run them only on purpose.

## Human validation (optional, not done)

The blind sheet is ready if this is wanted later:

1. Give `annotation/for_annotator/` to someone who has not seen the results. Do not send
   `annotation/key_do_not_share.csv` or anything from `data/`.
2. When the completed sheet comes back, run:

```powershell
.venv\Scripts\python.exe src\blind_annotation.py evaluate path\to\completed_sheet.csv
```

It reports agreement, Cohen's kappa, a confusion matrix and per-class scores, and refuses blank answers.
Do not change the rules to improve agreement after seeing it.

## Dataset credits

This is a non-commercial research project. `data/cyberstride` and `examples` contain small samples and
results derived from two public datasets, which remain the work of their authors:

- **CIC-IDS2017**, Canadian Institute for Cybersecurity, University of New Brunswick
  ([dataset page](https://www.unb.ca/cic/datasets/ids-2017.html)). I. Sharafaldin, A. H. Lashkari and
  A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic
  Characterization", ICISSP, 2018.
- **TON_IoT**, UNSW Canberra ([dataset page](https://research.unsw.edu.au/projects/toniot-datasets)).
  A. Alsaedi, N. Moustafa, Z. Tari, A. Mahmood and A. Anwar, "TON_IoT Telemetry Dataset: A New Generation
  Dataset of IoT and IIoT for Data-Driven Intrusion Detection Systems", IEEE Access, vol. 8,
  pp. 165130-165150, 2020. The dataset page lists further papers to cite. Commercial use needs the
  authors' permission.
