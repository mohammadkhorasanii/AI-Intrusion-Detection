# AI Intrusion Detection

سامانه تشخیص نفوذ شبکه با یادگیری ماشین. یک مدل **Random Forest** ترافیک شبکه را بر اساس پنج ویژگی اتصال به دو دسته **Normal** و **Suspicious** تقسیم می‌کند. نتیجه هر تحلیل همراه با میزان اطمینان مدل در یک داشبورد گرافیکی (Tkinter) نمایش داده و ذخیره می‌شود.

![Analyze tab](docs/screenshots/analyze.png)

---

## ویژگی‌ها

- **مدل یادگیری ماشین:** Random Forest با ۱۰۰ درخت و وزن‌دهی متوازن کلاس‌ها (`class_weight="balanced"`)
- **ارزیابی دقیق:** متریک‌های Test set به‌همراه **5-Fold Stratified Cross-Validation**
- **داشبورد گرافیکی با چهار تب:**
  - **Analyze:** ورود مشخصات اتصال، پیش‌بینی، میزان اطمینان و احتمال هر کلاس
  - **Live Monitor:** نمودار زنده احتمال مشکوک بودن و نمودار توزیع ترافیک
  - **History:** تاریخچه کامل با جست‌وجو، فیلتر، مرتب‌سازی و خروجی CSV
  - **Model Info:** متریک‌های ارزیابی و اهمیت ویژگی‌ها
- **ذخیره خودکار:** همه تحلیل‌ها در `results/detection_history.csv` ذخیره می‌شوند و با باز شدن دوباره برنامه بارگذاری می‌شوند
- **سازگار با صفحه‌های کوچک:** روی لپ‌تاپ‌هایی با بزرگ‌نمایی بالای ویندوز، چیدمان فشرده خودکار فعال می‌شود

---

## ساختار پروژه

```text
AI-Intrusion-Detection/
├── app.py                    # داشبورد گرافیکی (Tkinter)
├── main.py                   # آموزش، ارزیابی و ذخیره مدل
├── test_model.py             # تست سریع مدل در خط فرمان
├── requirements.txt          # کتابخانه‌های مورد نیاز
├── data/
│   ├── generate_data.py      # تولید دیتاست مصنوعی
│   └── network_traffic.csv   # دیتاست (۱۲۰۰ نمونه)
├── models/
│   └── intrusion_model.pkl   # مدل آموزش‌دیده
├── results/
│   ├── metrics.json          # متریک‌های Test set و Cross-Validation
│   ├── cv_metrics.csv        # نتیجه هر fold
│   ├── confusion_matrix.png
│   ├── feature_importance.png
│   └── detection_history.csv # تاریخچه تحلیل‌های داشبورد
└── docs/screenshots/         # تصاویر README
```

---

## نصب

پیش‌نیاز: **Python 3.10 یا بالاتر**

```bash
git clone https://github.com/mohammadkhorasanii/AI-Intrusion-Detection.git
cd AI-Intrusion-Detection
```

ساخت محیط مجازی (پیشنهادی):

```bash
python -m venv venv
```

فعال‌سازی در ویندوز:

```bash
venv\Scripts\activate
```

فعال‌سازی در لینوکس و مک:

```bash
source venv/bin/activate
```

نصب کتابخانه‌ها:

```bash
pip install -r requirements.txt
```

> Tkinter همراه Python روی ویندوز و مک نصب است. در لینوکس با `sudo apt install python3-tk` نصب می‌شود.

---

## اجرا

مدل آموزش‌دیده در `models/` موجود است، پس برای اجرای داشبورد فقط کافی است:

```bash
python app.py
```

مراحل کامل از ابتدا:

| مرحله | دستور | کار |
|---|---|---|
| ۱ | `python data/generate_data.py` | تولید دوباره دیتاست (با `seed` ثابت، همیشه همان داده) |
| ۲ | `python main.py` | آموزش، Cross-Validation، ارزیابی، ذخیره مدل و نمودارها |
| ۳ | `python test_model.py` | تست سریع مدل روی یک نمونه |
| ۴ | `python app.py` | اجرای داشبورد |

---

## روش کار

### داده

دیتاست به‌صورت **مصنوعی** با `data/generate_data.py` ساخته شده است: ۱۲۰۰ نمونه، شامل ۹۸۴ نمونه عادی و ۲۱۶ نمونه مشکوک. برای نزدیک‌تر شدن به ترافیک واقعی:

- توزیع ویژگی‌های دو کلاس **همپوشانی** دارد و از هم کاملاً جدا نیست.
- حجم داده با تعداد بسته‌ها **همبستگی** دارد.
- **۲٪ نویز برچسب** اضافه شده است تا نمونه‌های مبهم مثل دنیای واقعی وجود داشته باشند.

### ویژگی‌ها

| ویژگی | توضیح | واحد |
|---|---|---|
| `connection_duration` | مدت زمان اتصال | ثانیه |
| `packet_count` | تعداد بسته‌های ارسالی | بسته |
| `failed_logins` | تلاش‌های ناموفق ورود | بار |
| `data_transferred` | حجم داده منتقل‌شده | MB |
| `connection_count` | تعداد اتصال‌های هم‌زمان | اتصال |

### مدل و ارزیابی

- تقسیم داده: ۸۰٪ آموزش و ۲۰٪ آزمون (Stratified)
- مدل: `RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=42)`
- ارزیابی: Test set به‌همراه 5-Fold Stratified Cross-Validation روی کل داده

---

## نتایج

| متریک | Test set | CV (میانگین ± انحراف معیار) |
|---|---|---|
| Accuracy | 95.00% | 95.00% ± 1.81% |
| Precision | 87.80% | 88.15% ± 6.01% |
| Recall | 83.72% | 83.82% ± 5.01% |
| F1-score | 85.71% | 85.84% ± 4.84% |

**Confusion Matrix** روی ۲۴۰ نمونه Test set:

| | پیش‌بینی Normal | پیش‌بینی Suspicious |
|---|---|---|
| **واقعی Normal** | 192 | 5 |
| **واقعی Suspicious** | 7 | 36 |

نزدیک بودن نتیجه Test set و Cross-Validation نشان می‌دهد که نتیجه به یک تقسیم خاص داده وابسته نیست. Precision و Recall کلاس Suspicious پایین‌تر از Accuracy است، چون این کلاس کم‌تعدادتر است و نمونه‌های مرزی دارد.

**اهمیت ویژگی‌ها:** `data_transferred` (۲۷.۷٪)، `failed_logins` (۲۶.۸٪)، `connection_count` (۲۲.۰٪)، `connection_duration` (۱۲.۴٪) و `packet_count` (۱۱.۰٪).

---

## راهنمای داشبورد

### Analyze

مقادیر را وارد کنید یا یکی از دکمه‌های **Normal sample** و **Attack sample** را بزنید. بعد **ANALYZE TRAFFIC** را بزنید یا Enter را فشار دهید. نتیجه، میزان اطمینان مدل (High، Medium یا Low) و احتمال هر کلاس نمایش داده می‌شود.

### Live Monitor

![Live Monitor tab](docs/screenshots/live-monitor.png)

نمودار احتمال مشکوک بودن برای ۴۰ تحلیل آخر رسم می‌شود. خط‌چین زرد آستانه تصمیم (۵۰٪) را نشان می‌دهد. نمودار دونات نسبت Normal به Suspicious را نشان می‌دهد. هر دو نمودار بعد از هر تحلیل خودکار به‌روز می‌شوند.

### History

![History tab](docs/screenshots/history.png)

- جست‌وجوی متنی زنده: اگر چند کلمه بنویسید، ردیف باید همه آن‌ها را داشته باشد.
- فیلتر نتیجه، بازه زمانی، حداقل Confidence و حداقل Failed logins.
- مرتب‌سازی با کلیک روی عنوان ستون‌ها.
- **Export CSV** فقط ردیف‌های فیلترشده را ذخیره می‌کند.
- **Clear history** همه تاریخچه را پاک می‌کند و قبلش تأیید می‌گیرد.

### Model Info

![Model Info tab](docs/screenshots/model-info.png)

متریک‌ها از `results/metrics.json` خوانده می‌شوند. بعد از هر بار اجرای `main.py` این فایل به‌روز می‌شود.

---

## ارائه

سناریوی دمو، نکات کلیدی و پاسخ سؤال‌های احتمالی در [docs/PRESENTATION.md](docs/PRESENTATION.md) آمده است.

---

## محدودیت‌ها و کارهای آینده

- **داده مصنوعی است.** نتایج روی ترافیک واقعی ممکن است متفاوت باشد. قدم بعدی، آموزش و ارزیابی روی دیتاست‌های استاندارد مثل **NSL-KDD** یا **CICIDS2017** است.
- مدل فقط پنج ویژگی دارد و ویژگی‌هایی مثل پروتکل، پورت و الگوی زمانی را نمی‌بیند.
- آستانه تصمیم ۵۰٪ است. در کاربرد امنیتی معمولاً آستانه را پایین‌تر می‌گذارند تا Recall بالاتر برود.
- ورودی داشبورد دستی است. اتصال به ترافیک زنده شبکه (مثلاً با Scapy) یک توسعه طبیعی است.
