import sys
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import GroupKFold
from sklearn.utils.class_weight import compute_sample_weight
import xgboost as xgb

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

# 1.Dataset
df = pd.read_csv(config.OUTPUTS_XGBOOST_DIR / "iot23_balanced.csv")

# 2 (Categorical Features)  XGBoost
cat_cols = ["proto", "service", "conn_state"]
for col in cat_cols:
  df[col] = df[col].fillna("unknown").astype("category")

groups = df["scenario"]
y = df["is_malicious"]
X = df.drop(columns=["is_malicious", "detailed_label", "scenario"])

# 3 GroupKFold (5-Folds) لمنع Overfitting
gkf = GroupKFold(n_splits=5)
acc_scores = []
f1_scores = []
all_y_true = []
all_y_pred = []

print("XGBoost (GroupKFold)...\n")

for fold, (train_idx, val_idx) in enumerate(gkf.split(X, y, groups)):
  X_train, y_train = X.iloc[train_idx], y.iloc[train_idx]
  X_val, y_val = X.iloc[val_idx], y.iloc[val_idx]

  sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)

  model = xgb.XGBClassifier(
      n_estimators=500,
      learning_rate=0.05,
      max_depth=6,
      tree_method="hist",  
      enable_categorical=True,
      random_state=42,
      n_jobs=-1,
      eval_metric="logloss",
  )
  model.fit(X_train, y_train, sample_weight=sample_weights)

  preds = model.predict(X_val)
  acc = accuracy_score(y_val, preds)
  f1 = f1_score(y_val, preds, average="macro")

  acc_scores.append(acc)
  f1_scores.append(f1)
  all_y_true.extend(y_val)
  all_y_pred.extend(preds)

  print(f"Fold {fold+1} | Accuracy: {acc:.4f} | Macro F1-Score: {f1:.4f}")

print("\n" + "=" * 55)
print(
    f"(Mean Accuracy):      {np.mean(acc_scores):.4f} (±"
    f" {np.std(acc_scores):.4f})"
)
print(
    f"F1-Score (Mean Macro F1): {np.mean(f1_scores):.4f} (±"
    f" {np.std(f1_scores):.4f})"
)
print("=" * 55)
print("\n(Classification Report):")
print(
    classification_report(
        all_y_true,
        all_y_pred,
        target_names=["Benign (0)", "Malicious (1)"],
        digits=4,
    )
)

full_weights = compute_sample_weight(class_weight="balanced", y=y)
final_model = xgb.XGBClassifier(
    n_estimators=500,
    learning_rate=0.05,
    max_depth=6,
    tree_method="hist",
    enable_categorical=True,
    random_state=42,
    n_jobs=-1,
    eval_metric="logloss",
)
final_model.fit(X, y, sample_weight=full_weights)

model_bundle = {
    "model": final_model,
    "feature_names": list(X.columns),
    "cat_cols": cat_cols,
    "categories": {col: list(df[col].cat.categories) for col in cat_cols},
}

config.OUTPUTS_XGBOOST_DIR.mkdir(parents=True, exist_ok=True)
pkl_filename = config.OUTPUTS_XGBOOST_DIR / "iot23_ids_xgboost_model.pkl"
joblib.dump(model_bundle, pkl_filename, compress=3)
print(
    f"\n XGBoost: {pkl_filename}"
    " Output Kaggle)"
)

# 5. (Matplotlib)
fig, axes = plt.subplots(1, 3, figsize=(20, 5))

#  Accuracy vs F1-Score - Fold
folds_labels = [f"Fold {i+1}" for i in range(5)]
x_pos = np.arange(len(folds_labels))
width = 0.35

axes[0].bar(
    x_pos - width / 2, acc_scores, width, label="Accuracy", color="#2b7bba"
)
axes[0].bar(
    x_pos + width / 2, f1_scores, width, label="Macro F1-Score", color="#2ca02c"
)
axes[0].set_title(
    "XGBoost: Accuracy vs Macro F1 (GroupKFold)", fontsize=12, fontweight="bold"
)
axes[0].set_xticks(x_pos)
axes[0].set_xticklabels(folds_labels)
axes[0].set_ylim(0, 1.08)
axes[0].legend()
axes[0].grid(axis="y", linestyle="--", alpha=0.5)

# (Confusion Matrix)
cm = confusion_matrix(all_y_true, all_y_pred)
sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    ax=axes[1],
    xticklabels=["Benign (0)", "Malicious (1)"],
    yticklabels=["Benign (0)", "Malicious (1)"],
)
axes[1].set_title(
    "XGBoost Confusion Matrix (Out-of-Fold)", fontsize=12, fontweight="bold"
)
axes[1].set_xlabel("Predicted Label")
axes[1].set_ylabel("True Label")

# features XGBoost
importances = pd.Series(
    final_model.feature_importances_, index=X.columns
).sort_values(ascending=True)
importances.tail(10).plot(kind="barh", ax=axes[2], color="#ff7f0e")
axes[2].set_title(
    "Top 10 Most Important Features (XGBoost)", fontsize=12, fontweight="bold"
)
axes[2].set_xlabel("Importance Score (Gain)")
axes[2].grid(axis="x", linestyle="--", alpha=0.5)

plt.tight_layout()
plt.savefig(config.OUTPUTS_XGBOOST_DIR / "xgboost_evaluation_plots.png", dpi=300)
xgb_bench_dir = config.ROOT / "benchmarks" / "results" / "xgboost"
xgb_bench_dir.mkdir(parents=True, exist_ok=True)
plt.savefig(xgb_bench_dir / "xgboost_evaluation_plots.png", dpi=300)
plt.show()