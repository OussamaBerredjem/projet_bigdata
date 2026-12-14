
import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupKFold

# --------------------------------------------------
# 1. Paths
# --------------------------------------------------

DATA_PATH = "../outputs/XG-BOOST/iot23_balanced.csv"
MODEL_PATH = "../outputs/XG-BOOST/iot23_ids_xgboost_model.pkl"
OUTPUT_DIR = "../outputs/XG-BOOST/evaluation"

os.makedirs(OUTPUT_DIR, exist_ok=True)

# --------------------------------------------------
# 2. Load dataset and model
# --------------------------------------------------

df = pd.read_csv(DATA_PATH)
model_bundle = joblib.load(MODEL_PATH)

model = model_bundle["model"]
feature_names = model_bundle["feature_names"]
cat_cols = model_bundle["cat_cols"]
categories = model_bundle["categories"]

print("Model loaded successfully.")
print(f"Dataset shape: {df.shape}")

# --------------------------------------------------
# 3. Prepare data
# --------------------------------------------------

for col in cat_cols:
    df[col] = df[col].fillna("unknown")

    df[col] = pd.Categorical(
        df[col],
        categories=categories[col]
    )

X = df.drop(
    columns=["is_malicious", "detailed_label", "scenario"]
)

X = X[feature_names]

y = df["is_malicious"]
groups = df["scenario"]

# --------------------------------------------------
# 4. GroupKFold evaluation
# --------------------------------------------------

gkf = GroupKFold(n_splits=5)

all_y_true = []
all_y_pred = []

fold_results = []

print("\nXGBoost Evaluation (GroupKFold)\n")

for fold, (train_idx, val_idx) in enumerate(
    gkf.split(X, y, groups)
):

    X_val = X.iloc[val_idx]
    y_val = y.iloc[val_idx]

    predictions = model.predict(X_val)

    accuracy = accuracy_score(y_val, predictions)
    precision = precision_score(
        y_val, predictions, zero_division=0
    )
    recall = recall_score(
        y_val, predictions, zero_division=0
    )
    f1 = f1_score(
        y_val, predictions, zero_division=0
    )
    macro_f1 = f1_score(
        y_val, predictions, average="macro"
    )

    fold_results.append({
        "Fold": fold + 1,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "Macro F1": macro_f1,
    })

    all_y_true.extend(y_val.tolist())
    all_y_pred.extend(predictions.tolist())

    print(
        f"Fold {fold + 1} | "
        f"Accuracy: {accuracy:.4f} | "
        f"Macro F1: {macro_f1:.4f}"
    )

# --------------------------------------------------
# 5. Overall metrics
# --------------------------------------------------

print("\n" + "=" * 60)
print("OVERALL EVALUATION")
print("=" * 60)

accuracy = accuracy_score(all_y_true, all_y_pred)
precision = precision_score(
    all_y_true, all_y_pred, zero_division=0
)
recall = recall_score(
    all_y_true, all_y_pred, zero_division=0
)
f1 = f1_score(
    all_y_true, all_y_pred, zero_division=0
)
macro_f1 = f1_score(
    all_y_true, all_y_pred, average="macro"
)

print(f"Accuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1-score : {f1:.4f}")
print(f"Macro F1 : {macro_f1:.4f}")

print("\nClassification Report:\n")

report = classification_report(
    all_y_true,
    all_y_pred,
    target_names=["Benign (0)", "Malicious (1)"],
    digits=4,
    zero_division=0,
)

print(report)

# --------------------------------------------------
# 6. Confusion Matrix
# --------------------------------------------------

cm = confusion_matrix(all_y_true, all_y_pred)

plt.figure(figsize=(8, 6))

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Benign", "Malicious"],
    yticklabels=["Benign", "Malicious"],
)

plt.title("XGBoost - Confusion Matrix")
plt.xlabel("Predicted Label")
plt.ylabel("True Label")
plt.tight_layout()

plt.savefig(
    f"{OUTPUT_DIR}/confusion_matrix.png",
    dpi=300,
)

plt.show()

# --------------------------------------------------
# 7. Feature Importance
# --------------------------------------------------

importances = pd.Series(
    model.feature_importances_,
    index=feature_names,
).sort_values(ascending=False)

plt.figure(figsize=(10, 7))

importances.head(10).sort_values().plot(
    kind="barh",
    color="#ff7f0e",
)

plt.title("Top 10 Important Features")
plt.xlabel("Importance Score")
plt.tight_layout()

plt.savefig(
    f"{OUTPUT_DIR}/feature_importance.png",
    dpi=300,
)

plt.savefig("./results/xgboost/xgboost_evaluation_plots.png", dpi=300)


plt.show()

# --------------------------------------------------
# 8. Save evaluation results
# --------------------------------------------------

pd.DataFrame(fold_results).to_csv(
    f"{OUTPUT_DIR}/fold_results.csv",
    index=False,
)

with open(
    f"{OUTPUT_DIR}/classification_report.txt",
    "w",
) as file:
    file.write(str(report))

print("\nEvaluation completed successfully.")
print(f"Results saved in: {OUTPUT_DIR}")
