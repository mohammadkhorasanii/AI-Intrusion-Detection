import tkinter as tk
from tkinter import ttk, messagebox
import pandas as pd
import joblib
from pathlib import Path
from datetime import datetime

# -------------------------------
# 1. Project paths
# -------------------------------

BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "intrusion_model.pkl"
RESULTS_DIR = BASE_DIR / "results"
HISTORY_PATH = RESULTS_DIR / "detection_history.csv"

RESULTS_DIR.mkdir(exist_ok=True)

# -------------------------------
# 2. Main window
# -------------------------------

root = tk.Tk()
root.title("AI Intrusion Detection Dashboard")
root.geometry("1000x780")
root.minsize(850, 700)
root.configure(bg="#111827")

# Load trained model
try:
    model = joblib.load(MODEL_PATH)
except Exception as error:
    messagebox.showerror("Model Error", str(error))
    root.destroy()
    raise SystemExit

# -------------------------------
# 3. Statistics
# -------------------------------

total_count = 0
normal_count = 0
suspicious_count = 0

# -------------------------------
# 4. Header
# -------------------------------

header = tk.Frame(root, bg="#111827")
header.pack(fill="x", pady=20)

tk.Label(
    header,
    text="AI INTRUSION DETECTION",
    font=("Arial", 23, "bold"),
    fg="white",
    bg="#111827"
).pack()

tk.Label(
    header,
    text="Network Security Monitoring Dashboard",
    font=("Arial", 11),
    fg="#9CA3AF",
    bg="#111827"
).pack(pady=5)

# -------------------------------
# 5. Statistics cards
# -------------------------------

stats_frame = tk.Frame(root, bg="#111827")
stats_frame.pack(fill="x", padx=25, pady=10)

def create_card(parent, title, value, color):
    card = tk.Frame(
        parent,
        bg="#1F2937",
        padx=15,
        pady=15
    )

    tk.Label(
        card,
        text=title,
        font=("Arial", 11),
        fg="#D1D5DB",
        bg="#1F2937"
    ).pack()

    number = tk.Label(
        card,
        text=str(value),
        font=("Arial", 24, "bold"),
        fg=color,
        bg="#1F2937"
    )
    number.pack(pady=5)

    return card, number

total_card, total_value = create_card(
    stats_frame, "Total Analyzed", 0, "#60A5FA"
)

normal_card, normal_value = create_card(
    stats_frame, "Normal Traffic", 0, "#4ADE80"
)

suspicious_card, suspicious_value = create_card(
    stats_frame, "Suspicious Traffic", 0, "#F87171"
)

for card in [total_card, normal_card, suspicious_card]:
    card.pack(side="left", expand=True, fill="x", padx=7)

# -------------------------------
# 6. Input section
# -------------------------------

input_frame = tk.LabelFrame(
    root,
    text=" Network Traffic Information ",
    font=("Arial", 12, "bold"),
    fg="white",
    bg="#111827",
    padx=15,
    pady=12
)
input_frame.pack(fill="x", padx=30, pady=15)

fields = [
    ("Connection Duration", "300"),
    ("Packet Count", "200"),
    ("Failed Logins", "0"),
    ("Data Transferred", "20"),
    ("Connection Count", "5")
]

entries = {}

for index, (name, default) in enumerate(fields):

    tk.Label(
        input_frame,
        text=name,
        font=("Arial", 10),
        fg="white",
        bg="#111827"
    ).grid(row=index // 3, column=(index % 3) * 2,
           padx=8, pady=10, sticky="w")

    entry = tk.Entry(
        input_frame,
        width=13,
        font=("Arial", 11),
        justify="center"
    )
    entry.insert(0, default)

    entry.grid(
        row=index // 3,
        column=(index % 3) * 2 + 1,
        padx=8,
        pady=10
    )

    entries[name] = entry

# -------------------------------
# 7. Result section
# -------------------------------

result_frame = tk.Frame(root, bg="#111827")
result_frame.pack(fill="x", pady=10)

result_label = tk.Label(
    result_frame,
    text="WAITING FOR ANALYSIS",
    font=("Arial", 16, "bold"),
    fg="#D1D5DB",
    bg="#111827"
)
result_label.pack()

detail_label = tk.Label(
    result_frame,
    text="Enter traffic information and analyze.",
    font=("Arial", 10),
    fg="#9CA3AF",
    bg="#111827"
)
detail_label.pack(pady=5)

# Confidence meter
style = ttk.Style()
style.theme_use("clam")
for name, color in [
    ("High.Horizontal.TProgressbar", "#4ADE80"),
    ("Medium.Horizontal.TProgressbar", "#FBBF24"),
    ("Low.Horizontal.TProgressbar", "#F87171"),
]:
    style.configure(
        name,
        troughcolor="#374151",
        background=color,
        bordercolor="#1F2937",
        lightcolor=color,
        darkcolor=color
    )

confidence_title = tk.Label(
    result_frame,
    text="Model Confidence: --",
    font=("Arial", 11, "bold"),
    fg="#D1D5DB",
    bg="#111827"
)
confidence_title.pack(pady=(4, 2))

confidence_bar = ttk.Progressbar(
    result_frame,
    orient="horizontal",
    length=420,
    mode="determinate",
    maximum=100,
    style="High.Horizontal.TProgressbar"
)
confidence_bar.pack()

probability_label = tk.Label(
    result_frame,
    text="Normal: --   |   Suspicious: --",
    font=("Arial", 10),
    fg="#9CA3AF",
    bg="#111827"
)
probability_label.pack(pady=(4, 0))

# Analyze button

analyze_button = tk.Button(
    root,
    text="ANALYZE NETWORK TRAFFIC",
    font=("Arial", 12, "bold"),
    bg="#2563EB",
    fg="white",
    activebackground="#1D4ED8",
    activeforeground="white",
    width=30,
    height=2,
    command=lambda: analyze_traffic(),
    cursor="hand2"
)

analyze_button.pack(pady=10)

# -------------------------------
# 8. History table
# -------------------------------

history_frame = tk.LabelFrame(
    root,
    text=" Detection History ",
    font=("Arial", 12, "bold"),
    fg="white",
    bg="#111827",
    padx=10,
    pady=10
)
history_frame.pack(
    fill="both",
    expand=True,
    padx=25,
    pady=15
)

columns = (
    "time",
    "status",
    "failed_logins",
    "connection_count",
    "packet_count"
)

tree = ttk.Treeview(
    history_frame,
    columns=columns,
    show="headings",
    height=7
)

tree.heading("time", text="Time")
tree.heading("status", text="Result")
tree.heading("failed_logins", text="Failed Logins")
tree.heading("connection_count", text="Connections")
tree.heading("packet_count", text="Packets")

tree.column("time", width=170)
tree.column("status", width=130)
tree.column("failed_logins", width=120)
tree.column("connection_count", width=120)
tree.column("packet_count", width=100)

tree.pack(fill="both", expand=True)

tree.tag_configure("normal", foreground="#15803D")
tree.tag_configure("suspicious", foreground="#DC2626")

# -------------------------------
# 9. Update dashboard
# -------------------------------

def update_statistics():

    total_value.config(text=str(total_count))
    normal_value.config(text=str(normal_count))
    suspicious_value.config(text=str(suspicious_count))

def update_confidence(probabilities, classes, confidence):

    if confidence >= 90:
        level, bar_style, color = "High", "High", "#4ADE80"
    elif confidence >= 70:
        level, bar_style, color = "Medium", "Medium", "#FBBF24"
    else:
        level, bar_style, color = "Low", "Low", "#F87171"

    confidence_title.config(
        text=f"Model Confidence: {confidence:.2f}% ({level})",
        fg=color
    )
    confidence_bar.config(style=f"{bar_style}.Horizontal.TProgressbar")
    confidence_bar["value"] = confidence

    prob = dict(zip(classes, probabilities))
    probability_label.config(
        text=f"Normal: {prob.get(0, 0) * 100:.2f}%   |   "
             f"Suspicious: {prob.get(1, 0) * 100:.2f}%"
    )

# -------------------------------
# 10. Analyze traffic
# -------------------------------

def analyze_traffic():

    global total_count
    global normal_count
    global suspicious_count

    try:

        duration = float(
            entries["Connection Duration"].get()
        )

        packets = int(
            entries["Packet Count"].get()
        )

        failed = int(
            entries["Failed Logins"].get()
        )

        transferred = float(
            entries["Data Transferred"].get()
        )

        connections = int(
            entries["Connection Count"].get()
        )

        values = [
            duration, packets, failed,
            transferred, connections
        ]

        if any(value < 0 for value in values):
            raise ValueError("Values cannot be negative.")

        new_traffic = pd.DataFrame([{
            "connection_duration": duration,
            "packet_count": packets,
            "failed_logins": failed,
            "data_transferred": transferred,
            "connection_count": connections
        }])

        prediction = model.predict(new_traffic)[0]

        probabilities = model.predict_proba(new_traffic)[0]
        confidence = probabilities[
            list(model.classes_).index(prediction)
        ] * 100

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        total_count += 1

        if prediction == 1:

            status = "Suspicious"
            suspicious_count += 1

            result_label.config(
                text="WARNING: SUSPICIOUS TRAFFIC!",
                fg="#F87171"
            )

            detail_label.config(
                text="Possible intrusion attempt detected."
            )

            tag = "suspicious"

        else:

            status = "Normal"
            normal_count += 1

            result_label.config(
                text="TRAFFIC STATUS: NORMAL",
                fg="#4ADE80"
            )

            detail_label.config(
                text="No suspicious activity detected."
            )

            tag = "normal"

        # Update statistics and confidence meter
        update_statistics()
        update_confidence(probabilities, model.classes_, confidence)

        # Add to history table
        tree.insert(
            "",
            "end",
            values=(
                timestamp,
                status,
                failed,
                connections,
                packets
            ),
            tags=(tag,)
        )

        # Save history to CSV
        record = pd.DataFrame([{
            "timestamp": timestamp,
            "status": status,
            "connection_duration": duration,
            "packet_count": packets,
            "failed_logins": failed,
            "data_transferred": transferred,
            "connection_count": connections
        }])

        record.to_csv(
            HISTORY_PATH,
            mode="a",
            header=not HISTORY_PATH.exists(),
            index=False
        )

    except ValueError as error:

        messagebox.showerror(
            "Input Error",
            f"Please enter valid values.\n{error}"
        )

    except Exception as error:

        messagebox.showerror(
            "System Error",
            str(error)
        )

# -------------------------------
# 11. Load history from CSV
# -------------------------------

MAX_HISTORY_ROWS = 200

def load_history():

    global total_count
    global normal_count
    global suspicious_count

    if not HISTORY_PATH.exists():
        return

    try:
        history = pd.read_csv(HISTORY_PATH)
    except Exception as error:
        messagebox.showwarning(
            "History Warning",
            f"Could not load detection history.\n{error}"
        )
        return

    if history.empty or "status" not in history.columns:
        return

    # Statistics from all saved records
    total_count = len(history)
    suspicious_count = int((history["status"] == "Suspicious").sum())
    normal_count = int((history["status"] == "Normal").sum())
    update_statistics()

    # Show the most recent records in the table
    for _, row in history.tail(MAX_HISTORY_ROWS).iterrows():
        tag = "suspicious" if row["status"] == "Suspicious" else "normal"
        tree.insert(
            "",
            "end",
            values=(
                row.get("timestamp", ""),
                row["status"],
                row.get("failed_logins", ""),
                row.get("connection_count", ""),
                row.get("packet_count", "")
            ),
            tags=(tag,)
        )

    children = tree.get_children()
    if children:
        tree.see(children[-1])

# -------------------------------
# 12. Start application
# -------------------------------
load_history()

root.bind_all("<Return>", lambda event: analyze_traffic())

root.mainloop()