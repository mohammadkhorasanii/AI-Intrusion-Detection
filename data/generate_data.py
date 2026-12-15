import pandas as pd
import numpy as np
from pathlib import Path

# تنظیم تولید داده‌های تصادفی
np.random.seed(42)

# تعداد نمونه‌ها
normal_count = 1000
suspicious_count = 200


def clip_int(values, low, high):
    return np.clip(np.round(values), low, high).astype(int)


def clip_float(values, low, high):
    return np.clip(values, low, high)


# -------------------------------------------------------------
# تولید ترافیک عادی
# به‌جای بازه‌های کاملاً جدا، از توزیع نرمال استفاده می‌کنیم تا
# دم توزیع دو کلاس با هم همپوشانی داشته باشد (مثل ترافیک واقعی شبکه)
# -------------------------------------------------------------

normal_duration = clip_int(np.random.normal(260, 130, normal_count), 5, 650)
normal_packets = clip_int(np.random.normal(220, 150, normal_count), 5, 900)
normal_failed_logins = np.random.poisson(1.0, normal_count)
normal_connections = clip_int(np.random.normal(10, 6, normal_count), 1, 35)

# میزان داده منتقل‌شده با تعداد بسته‌ها همبستگی دارد (هرچه بسته بیشتر، داده بیشتر)
normal_data_transferred = clip_float(
    normal_packets * 0.12 + np.random.normal(0, 10, normal_count),
    0.2, 70
)

normal_data = pd.DataFrame({
    "connection_duration": normal_duration,
    "packet_count": normal_packets,
    "failed_logins": normal_failed_logins,
    "data_transferred": normal_data_transferred,
    "connection_count": normal_connections,
    "label": 0
})

# -------------------------------------------------------------
# تولید ترافیک مشکوک (مثل اسکن پورت، brute-force، نشت داده)
# میانگین‌ها بالاتر از ترافیک عادی هستند، اما انحراف‌معیار بزرگ
# باعث همپوشانی با ترافیک عادی می‌شود (نمونه‌های مرزی واقعی)
# -------------------------------------------------------------

suspicious_duration = clip_int(np.random.normal(110, 110, suspicious_count), 1, 600)
suspicious_packets = clip_int(np.random.normal(600, 400, suspicious_count), 10, 2500)
suspicious_failed_logins = np.random.poisson(4, suspicious_count)
suspicious_connections = clip_int(np.random.normal(24, 12, suspicious_count), 1, 100)

suspicious_data_transferred = clip_float(
    suspicious_packets * 0.18 + np.random.normal(0, 25, suspicious_count),
    0.5, 320
)

suspicious_data = pd.DataFrame({
    "connection_duration": suspicious_duration,
    "packet_count": suspicious_packets,
    "failed_logins": suspicious_failed_logins,
    "data_transferred": suspicious_data_transferred,
    "connection_count": suspicious_connections,
    "label": 1
})

# ترکیب دو مجموعه داده
data = pd.concat(
    [normal_data, suspicious_data],
    ignore_index=True
)

# مخلوط کردن داده‌ها
data = data.sample(frac=1, random_state=42).reset_index(drop=True)

# -------------------------------------------------------------
# نویز برچسب: در داده واقعی امنیتی همیشه چند درصد نمونه مرزی/مبهم
# وجود دارد (مثلاً یک کاربر عادی که اشتباه تایپی زیاد زده).
# بدون این نویز، مدل می‌تواند با ترکیب چندبعدی ویژگی‌ها هنوز هم
# کلاس‌ها را کاملاً و غیرواقعی از هم جدا کند.
# -------------------------------------------------------------
noise_ratio = 0.02
noise_count = int(len(data) * noise_ratio)
noise_idx = np.random.RandomState(42).choice(len(data), noise_count, replace=False)
data.loc[noise_idx, "label"] = 1 - data.loc[noise_idx, "label"]

# ذخیره فایل CSV
output_path = Path(__file__).parent / "network_traffic.csv"
data.to_csv(output_path, index=False)

# نمایش نتیجه
print("Dataset created successfully!")
print("Total samples:", len(data))
print("\nClass distribution:")
print(data["label"].value_counts())
print("\nFeature ranges per class:")
print(data.groupby("label").agg(["min", "max", "mean"]).T)
print("\nFirst 5 rows:")
print(data.head())
print("\nSaved to:", output_path)
