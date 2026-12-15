import pandas as pd
import joblib
from pathlib import Path

# مسیر پروژه
BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "intrusion_model.pkl"

# بارگذاری مدل آموزش‌دیده
model = joblib.load(MODEL_PATH)

print("=" * 45)
print("       AI INTRUSION DETECTION SYSTEM")
print("=" * 45)

# دریافت اطلاعات ترافیک جدید
new_traffic = pd.DataFrame([{
    "connection_duration": 300,
    "packet_count": 200,
    "failed_logins": 0,
    "data_transferred": 20,
    "connection_count": 5
}])

# پیش‌بینی مدل
prediction = model.predict(new_traffic)[0]

# نمایش نتیجه
print("\nAnalyzing network traffic...\n")

if prediction == 1:
    print("WARNING: Suspicious traffic detected!")
    print("Security Alert: Possible intrusion attempt.")
else:
    print("Traffic Status: Normal")
    print("No suspicious activity detected.")

print("\nAnalysis completed.")
print("=" * 45)