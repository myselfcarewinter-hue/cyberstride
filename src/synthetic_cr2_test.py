"""
CyberSTRIDE - Synthetic CR2 Capability Tests

Purpose:
1. Test the CR2 capability rule.
2. Verify that T >= 2 triggers CR2.
3. Verify that T = 1 does NOT trigger CR2.
4. Verify that CR2 promotes the final modality to AGENTIC_AI.
5. Verify that capability rules can promote but never downgrade.
6. Test the T=1 -> T=2 boundary.

CyberSTRIDE CR2 rule:

    CR2: T >= 2 -> minimum AGENTIC_AI

Current modality thresholds:

    C <= 0.66  -> LLM_CALL
    0.67-1.33  -> AI_ASSISTANT
    C >= 1.34  -> AGENTIC_AI

Complexity formula:

    C = 0.25R + 0.20T + 0.20S + 0.20D + 0.15SR
"""


from pathlib import Path
import pandas as pd


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "cyberstride"

OUTPUT_FILE = DATA_DIR / "synthetic_cr2_tests.csv"


# ============================================================
# CYBERSTRIDE WEIGHTS
# ============================================================

WEIGHTS = {
    "R": 0.25,
    "T": 0.20,
    "S": 0.20,
    "D": 0.20,
    "SR": 0.15,
}


# ============================================================
# MODALITY ORDER
# ============================================================

MODALITY_ORDER = {
    "LLM_CALL": 0,
    "AI_ASSISTANT": 1,
    "AGENTIC_AI": 2,
}


# ============================================================
# MODALITY THRESHOLDS
# ============================================================

def base_modality(score):
    """
    Determine modality from weighted complexity score.
    """

    if score <= 0.66:
        return "LLM_CALL"

    elif score < 1.34:
        return "AI_ASSISTANT"

    else:
        return "AGENTIC_AI"


# ============================================================
# COMPLEXITY CALCULATION
# ============================================================

def calculate_complexity(R, T, S, D, SR):
    """
    Calculate CyberSTRIDE weighted complexity score.
    """

    return (
        WEIGHTS["R"] * R
        + WEIGHTS["T"] * T
        + WEIGHTS["S"] * S
        + WEIGHTS["D"] * D
        + WEIGHTS["SR"] * SR
    )


# ============================================================
# CAPABILITY RULES
# ============================================================

def capability_rules(R, T, S, D, SR):
    """
    Determine which capability rules are triggered.
    """

    rules = []

    # CR1 - Reasoning
    if R >= 2:
        rules.append("CR1")

    # CR2 - Tool requirement
    if T >= 2:
        rules.append("CR2")

    # CR3 - State requirement
    if S >= 2:
        rules.append("CR3")

    # CR4 - Dynamicity + Self-reflection
    if D >= 2 and SR >= 2:
        rules.append("CR4")

    return rules


# ============================================================
# CAPABILITY PROMOTION
# ============================================================

def apply_capability_rules(base, rules):
    """
    Capability rules may promote a modality,
    but they must never downgrade it.
    """

    final_modality = base

    if "CR1" in rules:
        final_modality = "AGENTIC_AI"

    if "CR2" in rules:
        final_modality = "AGENTIC_AI"

    if "CR3" in rules:
        final_modality = "AGENTIC_AI"

    if "CR4" in rules:
        final_modality = "AGENTIC_AI"

    return final_modality


# ============================================================
# SYNTHETIC TEST CASES
# ============================================================

TEST_CASES = [

    # --------------------------------------------------------
    # TEST 1
    # T = 1
    # CR2 must NOT trigger.
    # --------------------------------------------------------

    {
        "test_id": "CR2-01",
        "description": "T=1 baseline",
        "R": 0,
        "T": 1,
        "S": 0,
        "D": 0,
        "SR": 0,
        "expected_cr2": False,
        "expected_base": "LLM_CALL",
        "expected_final": "LLM_CALL",
    },

    # --------------------------------------------------------
    # TEST 2
    # T = 2
    # CR2 MUST trigger.
    # Score = 0.40
    # Base = LLM_CALL
    # Final = AGENTIC_AI
    # --------------------------------------------------------

    {
        "test_id": "CR2-02",
        "description": "T=2 minimum CR2 trigger",
        "R": 0,
        "T": 2,
        "S": 0,
        "D": 0,
        "SR": 0,
        "expected_cr2": True,
        "expected_base": "LLM_CALL",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 3
    # T = 2 with moderate reasoning.
    # --------------------------------------------------------

    {
        "test_id": "CR2-03",
        "description": "T=2 with R=1",
        "R": 1,
        "T": 2,
        "S": 0,
        "D": 0,
        "SR": 0,
        "expected_cr2": True,
        "expected_base": "LLM_CALL",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 4
    # T = 2 with multiple moderate dimensions.
    # --------------------------------------------------------

    {
        "test_id": "CR2-04",
        "description": "T=2 with moderate complexity",
        "R": 1,
        "T": 2,
        "S": 1,
        "D": 1,
        "SR": 0,
        "expected_cr2": True,
        "expected_base": "AI_ASSISTANT",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 5
    # T = 2 while another capability rule also triggers.
    # --------------------------------------------------------

    {
        "test_id": "CR2-05",
        "description": "T=2 plus S=2",
        "R": 0,
        "T": 2,
        "S": 2,
        "D": 0,
        "SR": 0,
        "expected_cr2": True,
        "expected_base": "AI_ASSISTANT",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 6
    # T = 1 with high state.
    # CR2 must NOT trigger.
    # CR3 should trigger.
    # --------------------------------------------------------

    {
        "test_id": "CR2-06",
        "description": "T=1 but CR3 active",
        "R": 0,
        "T": 1,
        "S": 2,
        "D": 0,
        "SR": 0,
        "expected_cr2": False,
        "expected_base": "LLM_CALL",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 7
    # T = 1 with high reasoning.
    # CR2 must NOT trigger.
    # CR1 should trigger.
    # --------------------------------------------------------

    {
        "test_id": "CR2-07",
        "description": "T=1 but CR1 active",
        "R": 2,
        "T": 1,
        "S": 0,
        "D": 0,
        "SR": 0,
        "expected_cr2": False,
        "expected_base": "AI_ASSISTANT",
        "expected_final": "AGENTIC_AI",
    },

    # --------------------------------------------------------
    # TEST 8
    # T = 2 at high overall complexity.
    # Base already AGENTIC.
    # CR2 still triggers.
    # --------------------------------------------------------

    {
        "test_id": "CR2-08",
        "description": "T=2 high complexity",
        "R": 2,
        "T": 2,
        "S": 2,
        "D": 2,
        "SR": 2,
        "expected_cr2": True,
        "expected_base": "AGENTIC_AI",
        "expected_final": "AGENTIC_AI",
    },
]


# ============================================================
# RUN TESTS
# ============================================================

print("=" * 70)
print("CYBERSTRIDE SYNTHETIC CR2 CAPABILITY TESTS")
print("=" * 70)

print("\nProject directory:")
print(BASE_DIR)

print("\nCR2 rule:")
print("T >= 2 -> minimum AGENTIC_AI")

print("\nRunning controlled tests...")


results = []


for case in TEST_CASES:

    # --------------------------------------------------------
    # Calculate complexity
    # --------------------------------------------------------

    complexity_score = calculate_complexity(
        case["R"],
        case["T"],
        case["S"],
        case["D"],
        case["SR"],
    )

    # --------------------------------------------------------
    # Base modality
    # --------------------------------------------------------

    actual_base = base_modality(
        complexity_score
    )

    # --------------------------------------------------------
    # Capability rules
    # --------------------------------------------------------

    rules = capability_rules(
        case["R"],
        case["T"],
        case["S"],
        case["D"],
        case["SR"],
    )

    actual_cr2 = (
        "CR2" in rules
    )

    # --------------------------------------------------------
    # Final modality
    # --------------------------------------------------------

    actual_final = apply_capability_rules(
        actual_base,
        rules
    )

    # --------------------------------------------------------
    # Individual tests
    # --------------------------------------------------------

    cr2_pass = (
        actual_cr2
        == case["expected_cr2"]
    )

    base_pass = (
        actual_base
        == case["expected_base"]
    )

    final_pass = (
        actual_final
        == case["expected_final"]
    )

    # --------------------------------------------------------
    # Promotion-only check
    # --------------------------------------------------------

    promotion_only_pass = (
        MODALITY_ORDER[actual_final]
        >=
        MODALITY_ORDER[actual_base]
    )

    # --------------------------------------------------------
    # Overall
    # --------------------------------------------------------

    overall_pass = (
        cr2_pass
        and base_pass
        and final_pass
        and promotion_only_pass
    )

    results.append({

        "test_id":
            case["test_id"],

        "description":
            case["description"],

        "R":
            case["R"],

        "T":
            case["T"],

        "S":
            case["S"],

        "D":
            case["D"],

        "SR":
            case["SR"],

        "complexity_score":
            round(complexity_score, 4),

        "expected_cr2":
            case["expected_cr2"],

        "actual_cr2":
            actual_cr2,

        "triggered_rules":
            ",".join(rules) if rules else "NONE",

        "expected_base_modality":
            case["expected_base"],

        "actual_base_modality":
            actual_base,

        "expected_final_modality":
            case["expected_final"],

        "actual_final_modality":
            actual_final,

        "cr2_test_pass":
            cr2_pass,

        "base_modality_test_pass":
            base_pass,

        "final_modality_test_pass":
            final_pass,

        "promotion_only_test_pass":
            promotion_only_pass,

        "overall_pass":
            overall_pass,
    })


# ============================================================
# DATAFRAME
# ============================================================

results_df = pd.DataFrame(results)


# ============================================================
# SAVE
# ============================================================

results_df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# DISPLAY
# ============================================================

print("\n" + "=" * 70)
print("TEST RESULTS")
print("=" * 70)

display_columns = [

    "test_id",
    "description",

    "R",
    "T",
    "S",
    "D",
    "SR",

    "complexity_score",

    "expected_cr2",
    "actual_cr2",

    "triggered_rules",

    "expected_base_modality",
    "actual_base_modality",

    "expected_final_modality",
    "actual_final_modality",

    "overall_pass",
]

print(
    results_df[
        display_columns
    ].to_string(index=False)
)


# ============================================================
# SUMMARY
# ============================================================

total_tests = len(results_df)

passed_tests = int(
    results_df["overall_pass"].sum()
)

failed_tests = (
    total_tests
    - passed_tests
)

pass_rate = (
    passed_tests
    / total_tests
    * 100
    if total_tests > 0
    else 0
)


print("\n" + "=" * 70)
print("CR2 TEST SUMMARY")
print("=" * 70)

print(f"\nTotal tests : {total_tests}")
print(f"Passed      : {passed_tests}")
print(f"Failed      : {failed_tests}")
print(f"Pass rate   : {pass_rate:.2f}%")


# ============================================================
# CR2 ACTIVATION CHECK
# ============================================================

print("\n" + "=" * 70)
print("CR2 ACTIVATION CHECK")
print("=" * 70)

t_less_than_2 = results_df[
    results_df["T"] < 2
]

t_equal_2 = results_df[
    results_df["T"] >= 2
]

less_than_2_correct = (
    ~t_less_than_2["actual_cr2"]
).all()

equal_2_correct = (
    t_equal_2["actual_cr2"]
).all()


print(
    f"\nT < 2 → CR2 inactive: "
    f"{'PASS' if less_than_2_correct else 'FAIL'}"
)

print(
    f"T >= 2 → CR2 active: "
    f"{'PASS' if equal_2_correct else 'FAIL'}"
)


# ============================================================
# T=1 -> T=2 TRANSITION
# ============================================================

print("\n" + "=" * 70)
print("T=1 -> T=2 CAPABILITY BOUNDARY")
print("=" * 70)

transition_tests = results_df[
    results_df["test_id"].isin([
        "CR2-01",
        "CR2-02",
    ])
]

print(
    transition_tests[
        [
            "test_id",
            "T",
            "complexity_score",
            "actual_base_modality",
            "actual_cr2",
            "actual_final_modality",
        ]
    ].to_string(index=False)
)


transition_pass = (
    results_df.loc[
        results_df["test_id"] == "CR2-01",
        "actual_cr2"
    ].iloc[0] == False
    and
    results_df.loc[
        results_df["test_id"] == "CR2-02",
        "actual_cr2"
    ].iloc[0] == True
)


if transition_pass:

    print(
        "\nPASS: CR2 correctly activates at T=2."
    )

else:

    print(
        "\nFAIL: T=1 -> T=2 capability transition failed."
    )


# ============================================================
# CR2 PROMOTION CHECK
# ============================================================

print("\n" + "=" * 70)
print("CR2 MODALITY PROMOTION CHECK")
print("=" * 70)

cr2_cases = results_df[
    results_df["actual_cr2"] == True
]

cr2_promotion_pass = (
    cr2_cases["actual_final_modality"]
    .eq("AGENTIC_AI")
    .all()
)


if cr2_promotion_pass:

    print(
        "\nPASS: Every CR2 case results in AGENTIC_AI."
    )

else:

    print(
        "\nFAIL: At least one CR2 case did not "
        "promote to AGENTIC_AI."
    )


# ============================================================
# NO-DOWNGRADE CHECK
# ============================================================

print("\n" + "=" * 70)
print("NO-DOWNGRADE CHECK")
print("=" * 70)

no_downgrade_pass = (
    results_df[
        "promotion_only_test_pass"
    ].all()
)


if no_downgrade_pass:

    print(
        "\nPASS: Capability rules never downgrade "
        "the base modality."
    )

else:

    print(
        "\nFAIL: A capability rule downgraded "
        "the base modality."
    )


# ============================================================
# FINAL VALIDATION
# ============================================================

print("\n" + "=" * 70)
print("FINAL VALIDATION")
print("=" * 70)

all_tests_pass = (
    failed_tests == 0
    and less_than_2_correct
    and equal_2_correct
    and transition_pass
    and cr2_promotion_pass
    and no_downgrade_pass
)


if all_tests_pass:

    print(
        "\nPASS: Synthetic CR2 capability tests "
        "completed successfully."
    )

    print(
        "\nVerified:"
        "\n  [✓] T < 2 does not trigger CR2"
        "\n  [✓] T >= 2 triggers CR2"
        "\n  [✓] CR2 promotes to AGENTIC_AI"
        "\n  [✓] T=1 -> T=2 boundary"
        "\n  [✓] Capability rules do not downgrade"
    )

else:

    print(
        "\nFAIL: One or more CR2 tests failed."
    )


print("\nResults saved to:")
print(OUTPUT_FILE)

print("\nDONE.")