from pathlib import Path
import json
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data" / "cyberstride"

INPUT_FILE = DATA_DIR / "annotation_input_trust.csv"

RULES_FILE = DATA_DIR / "complexity_scoring_rules.json"

OUTPUT_FILE = DATA_DIR / "annotation_complexity.csv"

REPORT_FILE = DATA_DIR / "complexity_annotation_report.json"


def load_dataset():

    if not INPUT_FILE.exists():

        raise FileNotFoundError(
            f"Input dataset not found:\n{INPUT_FILE}"
        )

    print("\nLoading Input Trust annotated dataset...")

    df = pd.read_csv(INPUT_FILE)

    print(f"Shape: {df.shape}")

    return df


def load_rules():

    if not RULES_FILE.exists():

        raise FileNotFoundError(
            f"Complexity scoring rules not found:\n{RULES_FILE}"
        )

    with open(
        RULES_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        rules = json.load(file)

    print("\nComplexity scoring rules loaded.")

    return rules


def parse_subtasks(value):

    if pd.isna(value):

        return []

    value = str(value).strip()

    if not value:

        return []

    try:

        parsed = json.loads(value)

        if isinstance(parsed, list):

            return parsed

    except json.JSONDecodeError:

        pass

    return [value]


def get_text(row, column):

    value = row.get(
        column,
        ""
    )

    if pd.isna(value):

        return ""

    return str(value)


def contains_any(text, keywords):

    text = text.lower()

    return any(

        keyword in text

        for keyword in keywords

    )


def build_context(row, subtask):

    fields = [

        subtask,

        get_text(
            row,
            "incident_description"
        ),

        get_text(
            row,
            "soc_objective"
        ),

        get_text(
            row,
            "soc_scenario"
        ),

        get_text(
            row,
            "incident_type"
        )

    ]

    return " ".join(

        str(field)

        for field in fields

        if field

    ).lower()


def score_reasoning(text):

    high_keywords = [

        "root cause",

        "reconstruct",

        "attack sequence",

        "competing hypotheses",

        "multiple hypotheses",

        "deep investigation",

        "multi-stage",

        "determine whether",

        "investigate the cause"

    ]

    moderate_keywords = [

        "analyze",

        "analysis",

        "compare",

        "correlate",

        "determine",

        "investigate",

        "interpret",

        "assess",

        "evaluate",

        "identify the likely",

        "examine evidence"

    ]

    if contains_any(
        text,
        high_keywords
    ):

        return 2

    if contains_any(
        text,
        moderate_keywords
    ):

        return 1

    return 0

def score_tools(text):

    high_keywords = [
        "multiple telemetry sources",
        "multiple security data sources",
        "multiple sources",
        "multiple tools",
        "query multiple",
        "across siem",
        "across edr",
        "siem and edr",
        "edr and siem",
        "correlate siem",
        "threat intelligence and"
    ]

    moderate_keywords = [
        "query telemetry",
        "query additional telemetry",
        "available telemetry",
        "security logs",
        "relevant security logs",
        "query logs",
        "search telemetry",
        "search logs",
        "query siem",
        "siem query",
        "edr",
        "threat intelligence",
        "ip reputation",
        "external query",
        "inspect endpoint",
        "security data source"
    ]

    if contains_any(text, high_keywords):
        return 2

    if contains_any(text, moderate_keywords):
        return 1

    return 0


def score_state(text):

    high_keywords = [
        "multi-stage incident",
        "changing endpoint state",
        "changing environment",
        "persistent investigation",
        "response workflow",
        "coordinate response",
        "multiple system states",
        "maintain the investigation state",
        "track significant findings",
        "maintain investigation state"
    ]

    moderate_keywords = [
        "incident context",
        "related alerts",
        "across the investigation",
        "previous findings",
        "track findings",
        "maintain context",
        "multiple events",
        "correlate events",
        "investigation state",
        "track findings"
    ]

    if contains_any(text, high_keywords):
        return 2

    if contains_any(text, moderate_keywords):
        return 1

    return 0


def score_dynamicity(text):

    high_keywords = [
        "evolving intrusion",
        "iterative investigation",
        "iterative threat hunting",
        "adapt the investigation",
        "new evidence changes",
        "repeated decisions",
        "investigate next",
        "repeat investigation",
        "repeat investigation and validation",
        "update the investigation plan",
        "new evidence changes the situation"
    ]

    moderate_keywords = [
        "based on query results",
        "based on results",
        "conditional",
        "new evidence",
        "related alerts",
        "investigation results",
        "if suspicious",
        "depending on findings",
        "after each significant finding",
        "when new evidence"
    ]

    if contains_any(text, high_keywords):
        return 2

    if contains_any(text, moderate_keywords):
        return 1

    return 0


def score_self_reflection(text):

    high_keywords = [
        "continuously reassess",
        "reassess",
        "revise hypotheses",
        "revise hypothesis",
        "replan",
        "adapt strategy",
        "repeated validation",
        "continuously adapt",
        "re-evaluate",
        "re-evaluate the current hypothesis",
        "reevaluate",
        "reevaluate the current hypothesis",
        "update the investigation plan"
    ]

    moderate_keywords = [
        "validate",
        "verify",
        "check whether",
        "confirm",
        "review findings",
        "validate findings",
        "re-evaluate findings",
        "re-evaluate evidence",
        "reassess findings"
    ]

    if contains_any(text, high_keywords):
        return 2

    if contains_any(text, moderate_keywords):
        return 1

    return 0


def score_subtask(row, subtask):

    context = build_context(
        row,
        subtask
    )

    return {

        "subtask":

            subtask,

        "R":

            score_reasoning(
                context
            ),

        "T":

            score_tools(
                context
            ),

        "S":

            score_state(
                context
            ),

        "D":

            score_dynamicity(
                context
            ),

        "SR":

            score_self_reflection(
                context
            )

    }


def aggregate_scores(subtask_scores):

    if not subtask_scores:

        return {

            "R": 0,

            "T": 0,

            "S": 0,

            "D": 0,

            "SR": 0

        }

    return {

        "R":

            max(
                score["R"]
                for score in subtask_scores
            ),

        "T":

            max(
                score["T"]
                for score in subtask_scores
            ),

        "S":

            max(
                score["S"]
                for score in subtask_scores
            ),

        "D":

            max(
                score["D"]
                for score in subtask_scores
            ),

        "SR":

            max(
                score["SR"]
                for score in subtask_scores
            )

    }


def calculate_complexity_score(scores):

    return round(

        0.25 * scores["R"]

        +

        0.20 * scores["T"]

        +

        0.20 * scores["S"]

        +

        0.20 * scores["D"]

        +

        0.15 * scores["SR"],

        2

    )


def annotate_complexity(df):

    results = []

    total = len(df)

    print(
        "\nAnnotating complexity dimensions..."
    )

    for position, (_, row) in enumerate(
        df.iterrows(),
        start=1
    ):

        subtasks = parse_subtasks(
            row.get(
                "subtasks",
                ""
            )
        )

        if not subtasks:

            subtasks = [

                get_text(
                    row,
                    "soc_objective"
                )

            ]

        subtask_scores = [

            score_subtask(
                row,
                subtask
            )

            for subtask in subtasks

            if subtask

        ]

        aggregated_scores = aggregate_scores(
            subtask_scores
        )

        complexity_score = calculate_complexity_score(
            aggregated_scores
        )

        results.append({

            "subtask_scores":

                json.dumps(
                    subtask_scores
                ),

            "R_score":

                aggregated_scores["R"],

            "T_score":

                aggregated_scores["T"],

            "S_score":

                aggregated_scores["S"],

            "D_score":

                aggregated_scores["D"],

            "SR_score":

                aggregated_scores["SR"],

            "complexity_score":

                complexity_score

        })

        print(
            f"Processed {position}/{total}",
            end="\r"
        )

    results_df = pd.DataFrame(
        results
    )

    for column in results_df.columns:

        df[column] = results_df[column]

    return df


def validate_output(df):

    required_columns = [

        "subtask_scores",

        "R_score",

        "T_score",

        "S_score",

        "D_score",

        "SR_score",

        "complexity_score"

    ]

    missing_columns = [

        column

        for column in required_columns

        if column not in df.columns

    ]

    if missing_columns:

        raise ValueError(
            f"Missing columns:\n{missing_columns}"
        )

    score_columns = [

        "R_score",

        "T_score",

        "S_score",

        "D_score",

        "SR_score"

    ]

    for column in score_columns:

        invalid_scores = df[
            ~df[column].isin(
                [0, 1, 2]
            )
        ]

        if not invalid_scores.empty:

            raise ValueError(
                f"Invalid scores detected in {column}"
            )

    print(
        "\nComplexity annotation validation passed."
    )


def create_report(df):

    score_columns = [

        "R_score",

        "T_score",

        "S_score",

        "D_score",

        "SR_score"

    ]

    report = {

        "total_incidents":

            int(len(df)),

        "dimension_distributions": {},

        "complexity_statistics": {

            "minimum":

                float(
                    df[
                        "complexity_score"
                    ].min()
                ),

            "maximum":

                float(
                    df[
                        "complexity_score"
                    ].max()
                ),

            "mean":

                float(
                    df[
                        "complexity_score"
                    ].mean()
                )

        }

    }

    for column in score_columns:

        distribution = (

            df[column]

            .value_counts()

            .sort_index()

            .to_dict()

        )

        report[
            "dimension_distributions"
        ][column] = {

            str(key): int(value)

            for key, value in distribution.items()

        }

    with open(
        REPORT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )


def save_output(df):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print(
        f"\nOutput saved to:\n{OUTPUT_FILE}"
    )


def main():

    print("\n" + "=" * 60)

    print(
        "CYBERSTRIDE COMPLEXITY ANNOTATION"
    )

    print("=" * 60)

    df = load_dataset()

    load_rules()

    annotated_df = annotate_complexity(
        df
    )

    validate_output(
        annotated_df
    )

    save_output(
        annotated_df
    )

    create_report(
        annotated_df
    )

    print("\n" + "=" * 60)

    print(
        "COMPLEXITY ANNOTATION COMPLETED"
    )

    print("=" * 60)

    print(
        f"\nTotal incidents processed: "
        f"{len(annotated_df)}"
    )

    print(
        f"\nComplexity output:\n"
        f"{OUTPUT_FILE}"
    )

    print(
        f"\nReport:\n"
        f"{REPORT_FILE}"
    )


if __name__ == "__main__":

    main()