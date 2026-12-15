import json
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
from datetime import datetime

import joblib
import pandas as pd

# ==========================================================
# 1. Paths
# ==========================================================

BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "intrusion_model.pkl"
RESULTS_DIR = BASE_DIR / "results"
HISTORY_PATH = RESULTS_DIR / "detection_history.csv"
METRICS_PATH = RESULTS_DIR / "metrics.json"

RESULTS_DIR.mkdir(exist_ok=True)

HISTORY_COLUMNS = [
    "timestamp",
    "status",
    "confidence",
    "connection_duration",
    "packet_count",
    "failed_logins",
    "data_transferred",
    "connection_count"
]

# ==========================================================
# 2. Theme
# ==========================================================

COLORS = {
    "bg": "#0B1120",
    "surface": "#111827",
    "card": "#1F2937",
    "card_alt": "#18212F",
    "border": "#334155",
    "text": "#F9FAFB",
    "muted": "#9CA3AF",
    "subtle": "#6B7280",
    "primary": "#3B82F6",
    "primary_dark": "#2563EB",
    "green": "#22C55E",
    "yellow": "#F59E0B",
    "red": "#EF4444",
    "blue": "#60A5FA"
}

FONT = "Segoe UI"

# ----------------------------------------------------------
# Input fields: (label, column name, default, unit, type)
# ----------------------------------------------------------

FIELDS = [
    ("Connection Duration", "connection_duration", "300", "seconds", float),
    ("Packet Count", "packet_count", "200", "packets", int),
    ("Failed Logins", "failed_logins", "0", "attempts", int),
    ("Data Transferred", "data_transferred", "20", "MB", float),
    ("Connection Count", "connection_count", "5", "connections", int)
]

PRESETS = {
    "Normal sample": ["300", "200", "0", "20", "5"],
    "Attack sample": ["30", "1500", "12", "200", "80"]
}

# ==========================================================
# 3. Main window
# ==========================================================

root = tk.Tk()
root.title("AI Intrusion Detection Dashboard")
root.geometry("1120x780")
root.minsize(980, 700)
root.configure(bg=COLORS["bg"])

try:
    model = joblib.load(MODEL_PATH)
except Exception as error:
    messagebox.showerror("Model Error", f"Could not load the model.\n{error}")
    root.destroy()
    raise SystemExit

CLASSES = list(model.classes_)

# ==========================================================
# 4. ttk styles
# ==========================================================

style = ttk.Style()
style.theme_use("clam")

style.configure(".", background=COLORS["bg"], foreground=COLORS["text"],
                font=(FONT, 10))

style.configure("TNotebook", background=COLORS["bg"], borderwidth=0,
                bordercolor=COLORS["bg"], lightcolor=COLORS["bg"],
                darkcolor=COLORS["bg"], tabmargins=(0, 0, 0, 0))
style.configure("TNotebook.Tab", background=COLORS["bg"],
                foreground=COLORS["muted"], padding=(20, 9),
                font=(FONT, 10, "bold"), borderwidth=0,
                bordercolor=COLORS["bg"], lightcolor=COLORS["bg"],
                darkcolor=COLORS["bg"], focuscolor=COLORS["bg"])
style.map("TNotebook.Tab",
          background=[("selected", COLORS["card"]),
                      ("active", COLORS["surface"])],
          foreground=[("selected", COLORS["text"]),
                      ("active", COLORS["text"])],
          lightcolor=[("selected", COLORS["primary"])],
          expand=[("selected", (0, 0, 0, 0))])

style.configure("TFrame", background=COLORS["bg"])

style.configure("Treeview", background=COLORS["card"],
                fieldbackground=COLORS["card"], foreground=COLORS["text"],
                rowheight=30, borderwidth=0, font=(FONT, 10))
style.configure("Treeview.Heading", background=COLORS["surface"],
                foreground=COLORS["muted"], font=(FONT, 10, "bold"),
                borderwidth=0, padding=(6, 8), bordercolor=COLORS["surface"],
                lightcolor=COLORS["surface"], darkcolor=COLORS["surface"])
style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
style.map("Treeview",
          background=[("selected", COLORS["primary_dark"])],
          foreground=[("selected", COLORS["text"])])
style.map("Treeview.Heading",
          background=[("active", COLORS["card"])])

style.configure("Vertical.TScrollbar", background=COLORS["border"],
                troughcolor=COLORS["card"], borderwidth=0,
                bordercolor=COLORS["card"], lightcolor=COLORS["border"],
                darkcolor=COLORS["border"], arrowcolor=COLORS["muted"],
                gripcount=0)

style.configure("TCombobox", fieldbackground=COLORS["card"],
                background=COLORS["card"], foreground=COLORS["text"],
                arrowcolor=COLORS["text"], borderwidth=0,
                bordercolor=COLORS["border"], lightcolor=COLORS["card"],
                darkcolor=COLORS["card"], padding=(8, 5))
style.map("TCombobox",
          fieldbackground=[("readonly", COLORS["card"])],
          foreground=[("readonly", COLORS["text"])],
          selectbackground=[("readonly", COLORS["card"])],
          selectforeground=[("readonly", COLORS["text"])])
root.option_add("*TCombobox*Listbox.background", COLORS["card"])
root.option_add("*TCombobox*Listbox.foreground", COLORS["text"])

for name, color in [("High", COLORS["green"]),
                    ("Medium", COLORS["yellow"]),
                    ("Low", COLORS["red"]),
                    ("Normal", COLORS["green"]),
                    ("Suspicious", COLORS["red"])]:
    style.configure(f"{name}.Horizontal.TProgressbar",
                    troughcolor=COLORS["surface"], background=color,
                    bordercolor=COLORS["surface"], lightcolor=color,
                    darkcolor=color, thickness=12)

# ==========================================================
# 5. Small UI helpers
# ==========================================================


def card(parent, **pack_options):
    frame = tk.Frame(parent, bg=COLORS["card"],
                     highlightbackground=COLORS["border"],
                     highlightthickness=1, padx=18, pady=16)
    if pack_options:
        frame.pack(**pack_options)
    return frame


def label(parent, text="", size=10, weight="normal", color="text",
          bg="card", **options):
    return tk.Label(parent, text=text, font=(FONT, size, weight),
                    fg=COLORS.get(color, color), bg=COLORS[bg], **options)


def button(parent, text, command, kind="primary"):
    palette = {
        "primary": (COLORS["primary"], COLORS["primary_dark"], COLORS["text"]),
        "secondary": (COLORS["surface"], COLORS["border"], COLORS["text"]),
        "danger": (COLORS["surface"], COLORS["red"], COLORS["red"])
    }
    bg, active, fg = palette[kind]
    btn = tk.Button(parent, text=text, command=command,
                    font=(FONT, 10, "bold"), bg=bg, fg=fg,
                    activebackground=active, activeforeground=COLORS["text"],
                    relief="flat", bd=0, padx=16, pady=8, cursor="hand2",
                    highlightthickness=0)
    btn.bind("<Enter>", lambda e: btn.config(bg=active))
    btn.bind("<Leave>", lambda e: btn.config(bg=bg))
    return btn


# ==========================================================
# 6. Header
# ==========================================================

header = tk.Frame(root, bg=COLORS["bg"])
header.pack(fill="x", padx=28, pady=(20, 6))

title_box = tk.Frame(header, bg=COLORS["bg"])
title_box.pack(side="left")

label(title_box, "AI Intrusion Detection", 20, "bold", bg="bg").pack(anchor="w")
label(title_box, "Network Security Monitoring Dashboard", 10, color="muted",
      bg="bg").pack(anchor="w")

model_badge = tk.Frame(header, bg=COLORS["card"], padx=12, pady=6,
                       highlightbackground=COLORS["border"],
                       highlightthickness=1)
model_badge.pack(side="right")
label(model_badge, "●", 10, color="green").pack(side="left")
label(model_badge,
      f"  Model loaded · {type(model).__name__}", 9, color="muted"
      ).pack(side="left")

# ==========================================================
# 7. Statistics cards (shared by all tabs)
# ==========================================================

stats_frame = tk.Frame(root, bg=COLORS["bg"])
stats_frame.pack(fill="x", padx=22, pady=(10, 4))

total_count = 0
normal_count = 0
suspicious_count = 0


def stat_card(title, color):
    box = card(stats_frame, side="left", expand=True, fill="x", padx=6)
    accent = tk.Frame(box, bg=COLORS[color], width=4)
    accent.pack(side="left", fill="y", padx=(0, 14))
    text_box = tk.Frame(box, bg=COLORS["card"])
    text_box.pack(side="left", fill="x")
    label(text_box, title.upper(), 9, "bold", color="muted").pack(anchor="w")
    value = label(text_box, "0", 22, "bold", color=color)
    value.pack(anchor="w")
    return value


total_value = stat_card("Total analyzed", "blue")
normal_value = stat_card("Normal traffic", "green")
suspicious_value = stat_card("Suspicious traffic", "red")
rate_value = stat_card("Threat rate", "yellow")


def update_statistics():
    total_value.config(text=str(total_count))
    normal_value.config(text=str(normal_count))
    suspicious_value.config(text=str(suspicious_count))
    rate = suspicious_count / total_count * 100 if total_count else 0
    rate_value.config(text=f"{rate:.1f}%")


# ==========================================================
# 8. Tabs
# ==========================================================

notebook = ttk.Notebook(root)
notebook.pack(fill="both", expand=True, padx=22, pady=(10, 0))

analyze_tab = ttk.Frame(notebook, padding=(6, 16))
history_tab = ttk.Frame(notebook, padding=(6, 16))
model_tab = ttk.Frame(notebook, padding=(6, 16))

notebook.add(analyze_tab, text="  Analyze  ")
notebook.add(history_tab, text="  History  ")
notebook.add(model_tab, text="  Model Info  ")

# ==========================================================
# 9. Analyze tab
# ==========================================================

analyze_tab.columnconfigure(0, weight=5, uniform="col")
analyze_tab.columnconfigure(1, weight=6, uniform="col")
analyze_tab.rowconfigure(0, weight=1)

# ---------- Input card ----------

input_card = card(analyze_tab)
input_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

label(input_card, "Traffic Information", 13, "bold").pack(anchor="w")
label(input_card, "Enter connection features to analyze", 9,
      color="muted").pack(anchor="w", pady=(0, 12))

entries = {}

input_grid = tk.Frame(input_card, bg=COLORS["card"])
input_grid.pack(fill="x")
input_grid.columnconfigure(0, weight=1)

for index, (title, column, default, unit, _) in enumerate(FIELDS):
    label(input_grid, title, 10).grid(row=index, column=0, sticky="w",
                                      pady=6)
    label(input_grid, unit, 9, color="subtle", width=11, anchor="w"
          ).grid(row=index, column=2, sticky="w", padx=(8, 0))

    entry = tk.Entry(input_grid, width=12, font=(FONT, 11), justify="center",
                     bg=COLORS["surface"], fg=COLORS["text"],
                     insertbackground=COLORS["text"], relief="flat",
                     highlightthickness=1,
                     highlightbackground=COLORS["border"],
                     highlightcolor=COLORS["primary"])
    entry.insert(0, default)
    entry.grid(row=index, column=1, ipady=5)
    entries[column] = entry

preset_row = tk.Frame(input_card, bg=COLORS["card"])
preset_row.pack(fill="x", pady=(14, 0))
label(preset_row, "Quick fill:", 9, color="muted").pack(side="left")


def fill_preset(values):
    for (_, column, *_), value in zip(FIELDS, values):
        entries[column].delete(0, "end")
        entries[column].insert(0, value)


for preset_name, preset_values in PRESETS.items():
    button(preset_row, preset_name,
           lambda v=preset_values: fill_preset(v),
           kind="secondary").pack(side="left", padx=(8, 0))

analyze_button = button(input_card, "ANALYZE TRAFFIC   ⏎",
                        lambda: analyze_traffic())
analyze_button.config(font=(FONT, 11, "bold"), pady=12)
analyze_button.pack(fill="x", side="bottom", pady=(16, 0))

# ---------- Result card ----------

result_card = card(analyze_tab)
result_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

label(result_card, "Analysis Result", 13, "bold").pack(anchor="w")
label(result_card, "Model prediction for the current input", 9,
      color="muted").pack(anchor="w", pady=(0, 12))

status_badge = tk.Label(result_card, text="WAITING FOR ANALYSIS",
                        font=(FONT, 15, "bold"), fg=COLORS["muted"],
                        bg=COLORS["surface"], pady=18)
status_badge.pack(fill="x")

detail_label = label(result_card,
                     "Enter traffic information and press Analyze.",
                     10, color="muted")
detail_label.pack(anchor="w", pady=(10, 16))

confidence_row = tk.Frame(result_card, bg=COLORS["card"])
confidence_row.pack(fill="x")
label(confidence_row, "Model confidence", 10, "bold").pack(side="left")
confidence_value = label(confidence_row, "--", 10, "bold", color="muted")
confidence_value.pack(side="right")

confidence_bar = ttk.Progressbar(result_card, maximum=100,
                                 style="High.Horizontal.TProgressbar")
confidence_bar.pack(fill="x", pady=(6, 18))

label(result_card, "Class probabilities", 10, "bold").pack(anchor="w")

probability_widgets = {}

for class_name in ["Normal", "Suspicious"]:
    row = tk.Frame(result_card, bg=COLORS["card"])
    row.pack(fill="x", pady=(8, 0))
    label(row, class_name, 9, color="muted", width=10,
          anchor="w").pack(side="left")
    value = label(row, "--", 9, color="muted", width=8, anchor="e")
    value.pack(side="right")
    bar = ttk.Progressbar(row, maximum=100,
                          style=f"{class_name}.Horizontal.TProgressbar")
    bar.pack(side="left", fill="x", expand=True, padx=8)
    probability_widgets[class_name] = (bar, value)


def show_result(status, confidence, probabilities):
    suspicious = status == "Suspicious"
    color = COLORS["red"] if suspicious else COLORS["green"]

    status_badge.config(
        text="⚠  SUSPICIOUS TRAFFIC" if suspicious else "✓  TRAFFIC NORMAL",
        fg=color
    )
    detail_label.config(
        text="Possible intrusion attempt detected. Review this connection."
        if suspicious else "No suspicious activity detected.",
        fg=COLORS["text"]
    )

    if confidence >= 90:
        level, level_color = "High", COLORS["green"]
    elif confidence >= 70:
        level, level_color = "Medium", COLORS["yellow"]
    else:
        level, level_color = "Low", COLORS["red"]

    confidence_value.config(text=f"{confidence:.2f}%  ·  {level}",
                            fg=level_color)
    confidence_bar.config(style=f"{level}.Horizontal.TProgressbar")
    confidence_bar["value"] = confidence

    prob = dict(zip(CLASSES, probabilities))
    for class_id, class_name in [(0, "Normal"), (1, "Suspicious")]:
        percent = prob.get(class_id, 0) * 100
        bar, value = probability_widgets[class_name]
        bar["value"] = percent
        value.config(text=f"{percent:.2f}%", fg=COLORS["text"])


# ==========================================================
# 10. History tab
# ==========================================================

history_toolbar = tk.Frame(history_tab, bg=COLORS["bg"])
history_toolbar.pack(fill="x", pady=(0, 10))

label(history_toolbar, "Filter:", 10, color="muted", bg="bg").pack(side="left")

filter_var = tk.StringVar(value="All")
filter_box = ttk.Combobox(history_toolbar, textvariable=filter_var,
                          values=["All", "Normal", "Suspicious"],
                          state="readonly", width=12)
filter_box.pack(side="left", padx=8)

history_count_label = label(history_toolbar, "", 9, color="muted", bg="bg")
history_count_label.pack(side="left", padx=8)

table_card = tk.Frame(history_tab, bg=COLORS["card"],
                      highlightbackground=COLORS["border"],
                      highlightthickness=1)
table_card.pack(fill="both", expand=True)

tree_columns = [
    ("timestamp", "Time", 160),
    ("status", "Result", 110),
    ("confidence", "Confidence", 100),
    ("connection_duration", "Duration", 90),
    ("packet_count", "Packets", 90),
    ("failed_logins", "Failed Logins", 110),
    ("data_transferred", "Data (MB)", 90),
    ("connection_count", "Connections", 100)
]

tree = ttk.Treeview(table_card, columns=[c[0] for c in tree_columns],
                    show="headings")

for column, heading, width in tree_columns:
    tree.heading(column, text=heading)
    tree.column(column, width=width, anchor="center")

scrollbar = ttk.Scrollbar(table_card, orient="vertical", command=tree.yview)
tree.configure(yscrollcommand=scrollbar.set)
scrollbar.pack(side="right", fill="y")
tree.pack(fill="both", expand=True)

tree.tag_configure("normal", foreground=COLORS["green"])
tree.tag_configure("suspicious", foreground=COLORS["red"])
tree.tag_configure("odd", background=COLORS["card_alt"])

history = pd.DataFrame(columns=HISTORY_COLUMNS)


def format_cell(value, digits=None):
    if pd.isna(value) or value == "":
        return "—"
    if digits is not None:
        try:
            return f"{float(value):.{digits}f}"
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def refresh_history_table():
    tree.delete(*tree.get_children())

    selected = filter_var.get()
    rows = history if selected == "All" else history[history["status"] == selected]

    # Newest first
    rows = rows.sort_values("timestamp", ascending=False, kind="stable")

    for position, (_, row) in enumerate(rows.iterrows()):
        tags = ["suspicious" if row["status"] == "Suspicious" else "normal"]
        if position % 2:
            tags.append("odd")

        confidence = row.get("confidence")
        tree.insert("", "end", tags=tags, values=(
            format_cell(row.get("timestamp")),
            format_cell(row.get("status")),
            "—" if pd.isna(confidence) else f"{float(confidence):.2f}%",
            format_cell(row.get("connection_duration"), 1),
            format_cell(row.get("packet_count")),
            format_cell(row.get("failed_logins")),
            format_cell(row.get("data_transferred"), 1),
            format_cell(row.get("connection_count"))
        ))

    history_count_label.config(text=f"{len(rows)} of {len(history)} records")


filter_box.bind("<<ComboboxSelected>>", lambda e: refresh_history_table())


def export_history():
    if history.empty:
        messagebox.showinfo("Export", "There is no history to export.")
        return
    path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV files", "*.csv")],
        initialfile="detection_history_export.csv"
    )
    if path:
        history.to_csv(path, index=False)
        set_status(f"History exported to {path}")


def clear_history():
    global history, total_count, normal_count, suspicious_count

    if history.empty:
        return
    if not messagebox.askyesno(
        "Clear history",
        "Delete all saved detection history?\nThis cannot be undone."
    ):
        return

    history = pd.DataFrame(columns=HISTORY_COLUMNS)
    history.to_csv(HISTORY_PATH, index=False)
    total_count = normal_count = suspicious_count = 0
    update_statistics()
    refresh_history_table()
    set_status("History cleared")


button(history_toolbar, "Clear history", clear_history,
       kind="danger").pack(side="right")
button(history_toolbar, "Export CSV", export_history,
       kind="secondary").pack(side="right", padx=8)


def load_history():
    global history, total_count, normal_count, suspicious_count

    if not HISTORY_PATH.exists():
        return

    try:
        loaded = pd.read_csv(HISTORY_PATH)
    except Exception as error:
        messagebox.showwarning(
            "History Warning",
            f"Could not load detection history.\n{error}"
        )
        return

    if "status" not in loaded.columns:
        return

    # Older files have no confidence column
    history = loaded.reindex(columns=HISTORY_COLUMNS)

    total_count = len(history)
    suspicious_count = int((history["status"] == "Suspicious").sum())
    normal_count = int((history["status"] == "Normal").sum())

    update_statistics()
    refresh_history_table()


def save_record(record):
    global history

    new_row = pd.DataFrame([record], columns=HISTORY_COLUMNS)
    history = pd.concat([history, new_row], ignore_index=True)

    # Rewrite the header if an older file has different columns
    if HISTORY_PATH.exists():
        existing = list(pd.read_csv(HISTORY_PATH, nrows=0).columns)
        if existing != HISTORY_COLUMNS:
            history.to_csv(HISTORY_PATH, index=False)
            return

    new_row.to_csv(HISTORY_PATH, mode="a",
                   header=not HISTORY_PATH.exists(), index=False)


# ==========================================================
# 11. Model info tab
# ==========================================================

model_tab.columnconfigure(0, weight=1, uniform="m")
model_tab.columnconfigure(1, weight=1, uniform="m")
model_tab.rowconfigure(0, weight=1)

# ---------- Metrics ----------

metrics_card = card(model_tab)
metrics_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

label(metrics_card, "Evaluation Metrics", 13, "bold").pack(anchor="w")

metrics_source = label(metrics_card, "", 9, color="muted")
metrics_source.pack(anchor="w", pady=(0, 14))

metrics_table = tk.Frame(metrics_card, bg=COLORS["card"])
metrics_table.pack(fill="x")


def load_metrics():
    if not METRICS_PATH.exists():
        metrics_source.config(
            text="results/metrics.json not found. Run main.py to create it."
        )
        return

    try:
        with open(METRICS_PATH, encoding="utf-8") as file:
            metrics = json.load(file)
    except Exception as error:
        metrics_source.config(text=f"Could not read metrics: {error}")
        return

    cv = metrics.get("cross_validation", {})
    metrics_source.config(
        text=f"Last training: {metrics.get('timestamp', 'unknown')}  ·  "
             f"{cv.get('n_splits', '?')}-fold cross-validation"
    )

    headings = ["Metric", "Test set", "CV mean", "CV std"]
    for col, text in enumerate(headings):
        label(metrics_table, text, 9, "bold", color="muted",
              anchor="w" if col == 0 else "e"
              ).grid(row=0, column=col, sticky="ew", pady=(0, 8))
        metrics_table.columnconfigure(col, weight=1)

    test = metrics.get("test_set", {})
    cv_metrics = cv.get("metrics", {})

    for row, name in enumerate(["accuracy", "precision", "recall", "f1"],
                               start=1):
        cv_item = cv_metrics.get(name, {})
        values = [
            name.capitalize() if name != "f1" else "F1-score",
            f"{test[name] * 100:.2f}%" if name in test else "—",
            f"{cv_item['mean'] * 100:.2f}%" if "mean" in cv_item else "—",
            f"±{cv_item['std'] * 100:.2f}%" if "std" in cv_item else "—"
        ]
        for col, text in enumerate(values):
            label(metrics_table, text, 11, "bold" if col == 1 else "normal",
                  color="text" if col < 3 else "muted",
                  anchor="w" if col == 0 else "e"
                  ).grid(row=row, column=col, sticky="ew", pady=6)


tk.Frame(metrics_card, bg=COLORS["border"], height=1).pack(fill="x",
                                                          pady=16)
label(metrics_card, "Model details", 10, "bold").pack(anchor="w")

details = [
    ("Algorithm", type(model).__name__),
    ("Trees", getattr(model, "n_estimators", "—")),
    ("Features", getattr(model, "n_features_in_", "—")),
    ("Classes", "0 = Normal, 1 = Suspicious"),
    ("Model file", MODEL_PATH.relative_to(BASE_DIR).as_posix())
]

for name, value in details:
    row = tk.Frame(metrics_card, bg=COLORS["card"])
    row.pack(fill="x", pady=3)
    label(row, name, 10, color="muted").pack(side="left")
    label(row, str(value), 10).pack(side="right")

# ---------- Feature importance ----------

importance_card = card(model_tab)
importance_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

label(importance_card, "Feature Importance", 13, "bold").pack(anchor="w")
label(importance_card, "How much each feature contributes to the model", 9,
      color="muted").pack(anchor="w", pady=(0, 14))

importance_canvas = tk.Canvas(importance_card, bg=COLORS["card"],
                              highlightthickness=0, height=240)
importance_canvas.pack(fill="both", expand=True)


def draw_feature_importance(event=None):
    importance_canvas.delete("all")

    if not hasattr(model, "feature_importances_"):
        importance_canvas.create_text(
            10, 10, anchor="nw", fill=COLORS["muted"], font=(FONT, 10),
            text="This model does not provide feature importance."
        )
        return

    names = getattr(model, "feature_names_in_",
                    [f[1] for f in FIELDS])
    pretty = {column: title for title, column, *_ in FIELDS}
    items = sorted(zip(names, model.feature_importances_),
                   key=lambda item: item[1], reverse=True)

    width = importance_canvas.winfo_width() or 400
    label_width = 150
    value_width = 56
    bar_space = max(width - label_width - value_width, 40)
    top = max(value for _, value in items) or 1
    row_height = 40

    for index, (name, value) in enumerate(items):
        y = index * row_height + 12
        importance_canvas.create_text(
            0, y, anchor="w", fill=COLORS["text"], font=(FONT, 10),
            text=pretty.get(name, name)
        )
        importance_canvas.create_rectangle(
            label_width, y - 8, label_width + bar_space, y + 8,
            fill=COLORS["surface"], width=0
        )
        importance_canvas.create_rectangle(
            label_width, y - 8, label_width + bar_space * value / top, y + 8,
            fill=COLORS["primary"], width=0
        )
        importance_canvas.create_text(
            width, y, anchor="e", fill=COLORS["muted"], font=(FONT, 10),
            text=f"{value * 100:.1f}%"
        )


importance_canvas.bind("<Configure>", draw_feature_importance)

# ==========================================================
# 12. Status bar
# ==========================================================

status_bar = tk.Frame(root, bg=COLORS["surface"])
status_bar.pack(fill="x", side="bottom")

status_text = label(status_bar, "Ready", 9, color="muted", bg="surface",
                    padx=16, pady=6)
status_text.pack(side="left")
label(status_bar, "Press Enter to analyze", 9, color="subtle", bg="surface",
      padx=16).pack(side="right")


def set_status(message):
    status_text.config(text=message)


# ==========================================================
# 13. Analyze traffic
# ==========================================================


def read_inputs():
    values = {}
    for title, column, _, _, cast in FIELDS:
        raw = entries[column].get().strip()
        try:
            value = cast(raw)
        except ValueError:
            kind = "a whole number" if cast is int else "a number"
            raise ValueError(f"{title} must be {kind}.")
        if value < 0:
            raise ValueError(f"{title} cannot be negative.")
        values[column] = value
    return values


def analyze_traffic():
    global total_count, normal_count, suspicious_count

    try:
        values = read_inputs()
    except ValueError as error:
        messagebox.showerror("Input Error", str(error))
        return

    try:
        new_traffic = pd.DataFrame([values])
        prediction = model.predict(new_traffic)[0]
        probabilities = model.predict_proba(new_traffic)[0]
        confidence = probabilities[CLASSES.index(prediction)] * 100

        status = "Suspicious" if prediction == 1 else "Normal"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        total_count += 1
        if status == "Suspicious":
            suspicious_count += 1
        else:
            normal_count += 1

        show_result(status, confidence, probabilities)
        update_statistics()

        save_record({
            "timestamp": timestamp,
            "status": status,
            "confidence": round(confidence, 2),
            **values
        })
        refresh_history_table()

        set_status(f"Last analysis: {status} ({confidence:.2f}%) at {timestamp}")

    except Exception as error:
        messagebox.showerror("System Error", str(error))


# ==========================================================
# 14. Start application
# ==========================================================

load_history()
load_metrics()
update_statistics()
refresh_history_table()

root.bind("<Return>", lambda event: analyze_traffic())

root.mainloop()
