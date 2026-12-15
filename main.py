import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path
import json
import joblib
from datetime import datetime

from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    precision_score,
    recall_score,
    f1_score
)

# مسیرهای پروژه
BASE_DIR = Path(__file__).parent
DATA_PATH = BASE_DIR / "data" / "network_traffic.csv"
MODEL_DIR = BASE_DIR / "models"
RESULTS_DIR = BASE_DIR / "results"

MODEL_DIR.mkdir(exist_ok=True)
RESULTS_DIR.mkdir(exist_ok=True)

# 1. بارگذاری داده‌ها
data = pd.read_csv(DATA_PATH)

X = data.drop("label", axis=1)
y = data["label"]

# 2. تقسیم داده‌ها به آموزش و آزمون
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# 3. آموزش مدل
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced"
)

# 3.1 Cross-Validation (Stratified K-Fold) روی کل داده‌ها
N_SPLITS = 5
skf = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=42)
scoring = {
    "accuracy": "accuracy",
    "precision": "precision",
    "recall": "recall",
    "f1": "f1"
}

print(f"Running {N_SPLITS}-fold cross-validation...")
cv_results = cross_validate(
    model,
    X,
    y,
    cv=skf,
    scoring=scoring,
    n_jobs=-1
)

cv_summary = {}
cv_folds = pd.DataFrame({"fold": range(1, N_SPLITS + 1)})

print("\n========== CROSS-VALIDATION ==========")
for name in scoring:
    scores = cv_results[f"test_{name}"]
    cv_folds[name] = scores
    cv_summary[name] = {
        "mean": float(scores.mean()),
        "std": float(scores.std()),
        "folds": [float(v) for v in scores]
    }
    print(f"{name.capitalize():<10}: {scores.mean() * 100:.2f}% (+/- {scores.std() * 100:.2f}%)")

cv_folds.to_csv(RESULTS_DIR / "cv_metrics.csv", index=False)

print("\nTraining model...")
model.fit(X_train, y_train)

print("\nModel Classes:")
print(model.classes_)

print("\nProbability Test:")

test_data = pd.DataFrame([
    {
        "connection_duration": 300,
        "packet_count": 200,
        "failed_logins": 0,
        "data_transferred": 20,
        "connection_count": 5
    },
    {
        "connection_duration": 30,
        "packet_count": 1500,
        "failed_logins": 12,
        "data_transferred": 200,
        "connection_count": 80
    },
    {
        "connection_duration": 250,
        "packet_count": 350,
        "failed_logins": 2,
        "data_transferred": 45,
        "connection_count": 18
    }
])

probabilities = model.predict_proba(test_data)

for i, row in enumerate(probabilities):
    print(f"\nSample {i+1}")
    print(f"Normal: {row[0] * 100:.6f}%")
    print(f"Suspicious: {row[1] * 100:.6f}%")

# 4. پیش‌بینی
predictions = model.predict(X_test)

# 5. محاسبه معیارهای ارزیابی
accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions, zero_division=0)
recall = recall_score(y_test, predictions, zero_division=0)
f1 = f1_score(y_test, predictions, zero_division=0)

print("\n========== MODEL EVALUATION ==========")
print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1-score:  {f1 * 100:.2f}%")

# ذخیره متریک‌ها (Hold-out + Cross-Validation)
metrics = {
    "timestamp": datetime.now().isoformat(timespec="seconds"),
    "test_set": {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1)
    },
    "cross_validation": {
        "n_splits": N_SPLITS,
        "metrics": cv_summary
    }
}

with open(RESULTS_DIR / "metrics.json", "w", encoding="utf-8") as f:
    json.dump(metrics, f, indent=4, ensure_ascii=False)

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Normal", "Suspicious"],
    zero_division=0
))

# 6. محاسبه و نمایش Confusion Matrix
cm = confusion_matrix(y_test, predictions)

print("\nConfusion Matrix:")
print(cm)

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Normal", "Suspicious"]
)

display.plot(cmap="Blues", values_format="d")
plt.title("AI Intrusion Detection - Confusion Matrix")
plt.tight_layout()
plt.savefig(RESULTS_DIR / "confusion_matrix.png", dpi=300)
plt.show()

# 7. محاسبه Feature Importance
importance = pd.DataFrame({
    "Feature": X.columns,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\nFeature Importance:")
print(importance.to_string(index=False))

# 8. رسم نمودار اهمیت ویژگی‌ها
plt.figure(figsize=(9, 5))

plt.barh(
    importance["Feature"],
    importance["Importance"]
)

plt.xlabel("Importance")
plt.ylabel("Network Features")
plt.title("Random Forest - Feature Importance")
plt.gca().invert_yaxis()
plt.tight_layout()

plt.savefig(RESULTS_DIR / "feature_importance.png", dpi=300)
plt.show()

# 9. ذخیره مدل
joblib.dump(model, MODEL_DIR / "intrusion_model.pkl")

print("\nModel saved successfully!")
print("Results saved in:", RESULTS_DIR)