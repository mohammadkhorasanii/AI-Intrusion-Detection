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
# Fit the window to the screen (important on small or high-DPI displays)
screen_w = root.winfo_screenwidth()
screen_h = root.winfo_screenheight()
window_w = min(1120, screen_w - 40)
window_h = min(800, screen_h - 80)
root.geometry(
    f"{window_w}x{window_h}"
    f"+{(screen_w - window_w) // 2}+{max((screen_h - window_h) // 2 - 20, 0)}"
)
root.minsize(min(900, window_w), min(520, window_h))
root.configure(bg=COLORS["bg"])

# Compact layout for short screens (e.g. laptops with 150-200% display scaling)
COMPACT = screen_h < 820

if COMPACT:
    try:
        root.state("zoomed")      # maximize on Windows
    except tk.TclError:
        root.geometry(f"{screen_w - 20}x{screen_h - 60}+10+10")


def size(normal, compact):
    """Pick a size for the normal or compact layout."""
    return compact if COMPACT else normal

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
                     highlightthickness=1, padx=18, pady=size(14, 8))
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
header.pack(fill="x", padx=28, pady=size((14, 4), (8, 2)))

title_box = tk.Frame(header, bg=COLORS["bg"])
title_box.pack(side="left")

label(title_box, "AI Intrusion Detection", size(20, 15), "bold",
      bg="bg").pack(anchor="w")
if not COMPACT:
    label(title_box, "Network Security Monitoring Dashboard", 10,
          color="muted", bg="bg").pack(anchor="w")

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
stats_frame.pack(fill="x", padx=22, pady=size((8, 2), (4, 0)))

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
    value = label(text_box, "0", size(22, 16), "bold", color=color)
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
notebook.pack(fill="both", expand=True, padx=22, pady=size((8, 0), (4, 0)))

analyze_tab = ttk.Frame(notebook, padding=(6, size(12, 6)))
history_tab = ttk.Frame(notebook, padding=(6, size(12, 6)))
model_tab = ttk.Frame(notebook, padding=(6, size(12, 6)))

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
input_card.grid(row=0, column=0, sticky="new", padx=(0, 8))

label(input_card, "Traffic Information", 13, "bold").pack(anchor="w")
if not COMPACT:
    label(input_card, "Enter connection features to analyze", 9,
          color="muted").pack(anchor="w", pady=(0, 12))

# Actions are packed before the fields, so pack gives them space first
# and the Analyze button always stays visible.
actions = tk.Frame(input_card, bg=COLORS["card"])
actions.pack(side="bottom", fill="x", pady=(size(10, 6), 0))

entries = {}

input_grid = tk.Frame(input_card, bg=COLORS["card"])
input_grid.pack(fill="x")
input_grid.columnconfigure(0, weight=1)

for index, (title, column, default, unit, _) in enumerate(FIELDS):
    label(input_grid, title, 10).grid(row=index, column=0, sticky="w",
                                      pady=size(4, 2))
    label(input_grid, unit, 9, color="subtle", width=11, anchor="w"
          ).grid(row=index, column=2, sticky="w", padx=(8, 0))

    entry = tk.Entry(input_grid, width=12, font=(FONT, 11), justify="center",
                     bg=COLORS["surface"], fg=COLORS["text"],
                     insertbackground=COLORS["text"], relief="flat",
                     highlightthickness=1,
                     highlightbackground=COLORS["border"],
                     highlightcolor=COLORS["primary"])
    entry.insert(0, default)
    entry.grid(row=index, column=1, ipady=size(5, 3))
    entries[column] = entry

preset_row = tk.Frame(actions, bg=COLORS["card"])
preset_row.pack(fill="x")
label(preset_row, "Quick fill:", 9, color="muted").pack(side="left")


def fill_preset(values):
    for (_, column, *_), value in zip(FIELDS, values):
        entries[column].delete(0, "end")
        entries[column].insert(0, value)


for preset_name, preset_values in PRESETS.items():
    button(preset_row, preset_name,
           lambda v=preset_values: fill_preset(v),
           kind="secondary").pack(side="left", padx=(8, 0))

analyze_button = button(actions, "ANALYZE TRAFFIC   ⏎",
                        lambda: analyze_traffic())
analyze_button.config(font=(FONT, 11, "bold"), pady=size(12, 8))
analyze_button.pack(fill="x", pady=(size(12, 6), 0))

# ---------- Result card ----------

result_card = card(analyze_tab)
result_card.grid(row=0, column=1, sticky="new", padx=(8, 0))

label(result_card, "Analysis Result", 13, "bold").pack(anchor="w")
if not COMPACT:
    label(result_card, "Model prediction for the current input", 9,
          color="muted").pack(anchor="w", pady=(0, 12))

status_badge = tk.Label(result_card, text="WAITING FOR ANALYSIS",
                        font=(FONT, size(15, 13), "bold"),
                        fg=COLORS["muted"], bg=COLORS["surface"],
                        pady=size(12, 6))
status_badge.pack(fill="x")

detail_label = label(result_card,
                     "Enter traffic information and press Analyze.",
                     10, color="muted")
detail_label.pack(anchor="w", pady=size((8, 12), (4, 6)))

confidence_row = tk.Frame(result_card, bg=COLORS["card"])
confidence_row.pack(fill="x")
label(confidence_row, "Model confidence", 10, "bold").pack(side="left")
confidence_value = label(confidence_row, "--", 10, "bold", color="muted")
confidence_value.pack(side="right")

confidence_bar = ttk.Progressbar(result_card, maximum=100,
                                 style="High.Horizontal.TProgressbar")
confidence_bar.pack(fill="x", pady=size((6, 12), (4, 6)))

label(result_card, "Class probabilities", 10, "bold").pack(anchor="w")

probability_widgets = {}

for class_name in ["Normal", "Suspicious"]:
    row = tk.Frame(result_card, bg=COLORS["card"])
    row.pack(fill="x", pady=(size(6, 3), 0))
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
history_toolbar.pack(fill="x", pady=(0, 6))

filter_bar = tk.Frame(history_tab, bg=COLORS["bg"])
filter_bar.pack(fill="x", pady=(0, size(10, 6)))


def toolbar_entry(parent, width, placeholder=""):
    """Dark entry with an optional grey placeholder text."""
    entry = tk.Entry(parent, width=width, font=(FONT, 10),
                     bg=COLORS["card"], fg=COLORS["text"],
                     insertbackground=COLORS["text"], relief="flat",
                     highlightthickness=1,
                     highlightbackground=COLORS["border"],
                     highlightcolor=COLORS["primary"])
    entry.placeholder = placeholder

    def show_placeholder(event=None):
        if placeholder and not entry.get():
            entry.insert(0, placeholder)
            entry.config(fg=COLORS["subtle"])

    def hide_placeholder(event=None):
        if placeholder and entry.cget("fg") == COLORS["subtle"]:
            entry.delete(0, "end")
            entry.config(fg=COLORS["text"])

    entry.bind("<FocusIn>", hide_placeholder)
    entry.bind("<FocusOut>", show_placeholder)
    entry.show_placeholder = show_placeholder
    show_placeholder()
    return entry


def entry_value(entry):
    """Text of an entry, ignoring its placeholder."""
    if entry.cget("fg") == COLORS["subtle"]:
        return ""
    return entry.get().strip()


# ---------- Row 1: search + result + period ----------

label(history_toolbar, "🔍", 11, color="muted", bg="bg").pack(side="left")
search_entry = toolbar_entry(history_toolbar, 30,
                             "Search time, result or values…")
search_entry.pack(side="left", padx=(6, 14), ipady=5)

label(history_toolbar, "Result:", 10, color="muted", bg="bg").pack(side="left")
filter_var = tk.StringVar(value="All")
filter_box = ttk.Combobox(history_toolbar, textvariable=filter_var,
                          values=["All", "Normal", "Suspicious"],
                          state="readonly", width=11)
filter_box.pack(side="left", padx=(6, 14))

PERIODS = {
    "All time": None,
    "Today": "today",
    "Last 24 hours": pd.Timedelta(hours=24),
    "Last 7 days": pd.Timedelta(days=7),
    "Last 30 days": pd.Timedelta(days=30)
}

label(history_toolbar, "Period:", 10, color="muted", bg="bg").pack(side="left")
period_var = tk.StringVar(value="All time")
period_box = ttk.Combobox(history_toolbar, textvariable=period_var,
                          values=list(PERIODS), state="readonly", width=13)
period_box.pack(side="left", padx=6)

# ---------- Row 2: numeric filters + count ----------

label(filter_bar, "Confidence ≥", 10, color="muted", bg="bg").pack(side="left")
min_confidence_entry = toolbar_entry(filter_bar, 6)
min_confidence_entry.pack(side="left", padx=(6, 2), ipady=3)
label(filter_bar, "%", 10, color="muted", bg="bg").pack(side="left",
                                                        padx=(0, 14))

label(filter_bar, "Failed logins ≥", 10, color="muted",
      bg="bg").pack(side="left")
min_failed_entry = toolbar_entry(filter_bar, 6)
min_failed_entry.pack(side="left", padx=(6, 14), ipady=3)

history_count_label = label(filter_bar, "", 9, color="muted", bg="bg")
history_count_label.pack(side="left", padx=8)

filter_error_label = label(filter_bar, "", 9, color="yellow", bg="bg")
filter_error_label.pack(side="left")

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


sort_state = {"column": "timestamp", "descending": True}

NUMERIC_SORT = {"confidence", "connection_duration", "packet_count",
                "failed_logins", "data_transferred", "connection_count"}


def read_number(entry, name):
    text = entry_value(entry).replace("%", "")
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        raise ValueError(f"{name} must be a number")


def filtered_history():
    """Rows of the history that match the current filters, sorted."""
    rows = history

    selected = filter_var.get()
    if selected != "All":
        rows = rows[rows["status"] == selected]

    period = PERIODS.get(period_var.get())
    if period is not None and not rows.empty:
        times = pd.to_datetime(rows["timestamp"], errors="coerce")
        now = pd.Timestamp.now()
        if period == "today":
            rows = rows[times.dt.normalize() == now.normalize()]
        else:
            rows = rows[times >= now - period]

    filter_error_label.config(text="")
    try:
        min_confidence = read_number(min_confidence_entry, "Confidence")
        min_failed = read_number(min_failed_entry, "Failed logins")
    except ValueError as error:
        filter_error_label.config(text=f"⚠ {error}")
        min_confidence = min_failed = None

    if min_confidence is not None:
        rows = rows[pd.to_numeric(rows["confidence"], errors="coerce")
                    >= min_confidence]
    if min_failed is not None:
        rows = rows[pd.to_numeric(rows["failed_logins"], errors="coerce")
                    >= min_failed]

    # Free-text search: every word must appear somewhere in the row
    words = entry_value(search_entry).lower().split()
    if words and not rows.empty:
        text = rows.apply(
            lambda row: " ".join(str(value) for value in row.values),
            axis=1
        ).str.lower()
        mask = pd.Series(True, index=rows.index)
        for word in words:
            mask &= text.str.contains(word, regex=False)
        rows = rows[mask]

    column = sort_state["column"]
    key = None
    if column in NUMERIC_SORT:
        key = lambda values: pd.to_numeric(values, errors="coerce")
    rows = rows.sort_values(column, ascending=not sort_state["descending"],
                            kind="stable", key=key, na_position="last")
    return rows


def refresh_history_table():
    tree.delete(*tree.get_children())

    rows = filtered_history()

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

    history_count_label.config(
        text=f"Showing {len(rows)} of {len(history)} records"
    )

    # Arrow on the sorted column
    for column, heading, _ in tree_columns:
        arrow = ""
        if column == sort_state["column"]:
            arrow = "  ▼" if sort_state["descending"] else "  ▲"
        tree.heading(column, text=heading + arrow)


def sort_by(column):
    if sort_state["column"] == column:
        sort_state["descending"] = not sort_state["descending"]
    else:
        sort_state["column"] = column
        sort_state["descending"] = column in NUMERIC_SORT | {"timestamp"}
    refresh_history_table()


for column, _, _ in tree_columns:
    tree.heading(column, command=lambda c=column: sort_by(c))

_search_job = None


def schedule_refresh(event=None):
    """Refresh shortly after typing stops."""
    global _search_job
    if _search_job is not None:
        root.after_cancel(_search_job)
    _search_job = root.after(200, refresh_history_table)


for entry in (search_entry, min_confidence_entry, min_failed_entry):
    entry.bind("<KeyRelease>", schedule_refresh)
    entry.bind("<Escape>", lambda e: reset_filters())

filter_box.bind("<<ComboboxSelected>>", lambda e: refresh_history_table())
period_box.bind("<<ComboboxSelected>>", lambda e: refresh_history_table())


def reset_filters():
    for entry in (search_entry, min_confidence_entry, min_failed_entry):
        entry.delete(0, "end")
        entry.config(fg=COLORS["text"])
        if root.focus_get() is not entry:
            entry.show_placeholder()
    filter_var.set("All")
    period_var.set("All time")
    sort_state.update(column="timestamp", descending=True)
    refresh_history_table()


button(filter_bar, "Reset filters", reset_filters,
       kind="secondary").pack(side="right")


def export_history():
    rows = filtered_history()
    if rows.empty:
        messagebox.showinfo("Export", "There are no records to export.")
        return
    path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV files", "*.csv")],
        initialfile="detection_history_export.csv"
    )
    if path:
        rows.to_csv(path, index=False)
        set_status(f"Exported {len(rows)} records to {path}")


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
    refresh_charts()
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
                  ).grid(row=row, column=col, sticky="ew",
                         pady=size(6, 2))


tk.Frame(metrics_card, bg=COLORS["border"], height=1).pack(
    fill="x", pady=size(16, 8))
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
    row.pack(fill="x", pady=size(3, 1))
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
# 11.1 Live monitor tab
# ==========================================================

LIVE_WINDOW = 40          # number of recent analyses shown on the timeline
FEATURE_COLUMNS = [column for _, column, *_ in FIELDS]

monitor_tab = ttk.Frame(notebook, padding=(6, size(12, 6)))
notebook.insert(1, monitor_tab, text="  Live Monitor  ")

monitor_tab.columnconfigure(0, weight=7, uniform="live")
monitor_tab.columnconfigure(1, weight=3, uniform="live")
monitor_tab.rowconfigure(0, weight=1)

# ---------- Timeline card ----------

timeline_card = card(monitor_tab)
timeline_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

timeline_header = tk.Frame(timeline_card, bg=COLORS["card"])
timeline_header.pack(fill="x")
label(timeline_header, "Suspicious Probability Timeline", 13,
      "bold").pack(side="left")
live_dot = label(timeline_header, "●  LIVE", 9, "bold", color="red")
live_dot.pack(side="right")

timeline_subtitle = label(timeline_card,
                          f"Last {LIVE_WINDOW} analyses · "
                          "dashed line = 50% decision threshold",
                          9, color="muted")
timeline_subtitle.pack(anchor="w", pady=(0, 10))

timeline_canvas = tk.Canvas(timeline_card, bg=COLORS["card"],
                            highlightthickness=0)
timeline_canvas.pack(fill="both", expand=True)

# ---------- Distribution card ----------

distribution_card = card(monitor_tab)
distribution_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

label(distribution_card, "Traffic Distribution", 13, "bold").pack(anchor="w")
label(distribution_card, "All saved analyses", 9,
      color="muted").pack(anchor="w", pady=(0, 10))

donut_canvas = tk.Canvas(distribution_card, bg=COLORS["card"],
                         highlightthickness=0, height=size(190, 130))
donut_canvas.pack(fill="x")

legend_frame = tk.Frame(distribution_card, bg=COLORS["card"])
legend_frame.pack(fill="x", pady=(size(12, 6), 0))

legend_values = {}
for name, color in [("Normal", "green"), ("Suspicious", "red")]:
    row = tk.Frame(legend_frame, bg=COLORS["card"])
    row.pack(fill="x", pady=size(3, 1))
    label(row, "■", 11, color=color).pack(side="left")
    label(row, f"  {name}", 10).pack(side="left")
    value = label(row, "0", 10, "bold")
    value.pack(side="right")
    legend_values[name] = value

tk.Frame(distribution_card, bg=COLORS["border"], height=1).pack(
    fill="x", pady=size(14, 6))
label(distribution_card, "Recent threat rate", 10, "bold").pack(anchor="w")
recent_rate_value = label(distribution_card, "—", size(20, 15), "bold",
                          color="yellow")
recent_rate_value.pack(anchor="w")
recent_rate_note = label(distribution_card, "", 9, color="muted")
recent_rate_note.pack(anchor="w")

# ---------- Chart data ----------

timeline_points = []      # (timestamp, suspicious %, status)


def refresh_charts():
    """Recompute chart data from history and redraw both charts."""
    global timeline_points

    recent = history.dropna(subset=FEATURE_COLUMNS)
    recent = recent.sort_values("timestamp", kind="stable").tail(LIVE_WINDOW)

    timeline_points = []
    if not recent.empty:
        probabilities = model.predict_proba(recent[FEATURE_COLUMNS])
        suspicious_index = CLASSES.index(1) if 1 in CLASSES else -1
        for (_, row), prob in zip(recent.iterrows(), probabilities):
            timeline_points.append((
                str(row["timestamp"]),
                prob[suspicious_index] * 100,
                row["status"]
            ))

    draw_timeline()
    draw_distribution()


def draw_timeline(event=None):
    canvas = timeline_canvas
    canvas.delete("all")

    width = canvas.winfo_width()
    height = canvas.winfo_height()
    if width < 50 or height < 50:
        return

    left, right, top, bottom = 46, 16, 12, 34
    plot_w = width - left - right
    plot_h = height - top - bottom

    def y_pos(percent):
        return top + plot_h * (1 - percent / 100)

    # Grid and axis labels
    for percent in (0, 25, 50, 75, 100):
        y = y_pos(percent)
        canvas.create_line(left, y, width - right, y,
                           fill=COLORS["border"] if percent else COLORS["subtle"])
        canvas.create_text(left - 8, y, anchor="e", text=f"{percent}%",
                           fill=COLORS["subtle"], font=(FONT, 8))

    # Suspicious zone and threshold
    canvas.create_rectangle(left, y_pos(100), width - right, y_pos(50),
                            fill="#2A1A22", width=0)
    canvas.tag_lower(canvas.find_all()[-1])
    canvas.create_line(left, y_pos(50), width - right, y_pos(50),
                       fill=COLORS["yellow"], dash=(5, 4))

    if not timeline_points:
        canvas.create_text(left + plot_w / 2, y_pos(25),
                           text="No analyses yet. Run one in the Analyze tab.",
                           fill=COLORS["muted"], font=(FONT, 10))
        return

    count = len(timeline_points)
    step = plot_w / max(count - 1, 1)

    def x_pos(index):
        return left + (index * step if count > 1 else plot_w / 2)

    coords = []
    for index, (_, percent, _) in enumerate(timeline_points):
        coords.extend([x_pos(index), y_pos(percent)])

    # Area under the line
    if count > 1:
        area = [x_pos(0), y_pos(0)] + coords + [x_pos(count - 1), y_pos(0)]
        canvas.create_polygon(area, fill="#1E2B45", outline="")
        canvas.create_line(coords, fill=COLORS["primary"], width=2,
                           smooth=False)

    # Points
    for index, (_, percent, status) in enumerate(timeline_points):
        x, y = x_pos(index), y_pos(percent)
        color = COLORS["red"] if status == "Suspicious" else COLORS["green"]
        radius = 6 if index == count - 1 else 4
        canvas.create_oval(x - radius, y - radius, x + radius, y + radius,
                           fill=color, outline=COLORS["card"], width=1)

    # Latest value label
    _, last_percent, _ = timeline_points[-1]
    x, y = x_pos(count - 1), y_pos(last_percent)
    anchor = "se" if last_percent < 85 else "ne"
    offset = -10 if anchor == "se" else 10
    canvas.create_text(x - 4, y + offset, anchor=anchor,
                       text=f"{last_percent:.1f}%", fill=COLORS["text"],
                       font=(FONT, 9, "bold"))

    # Time labels (first and last)
    first_time = timeline_points[0][0][-8:]
    last_time = timeline_points[-1][0][-8:]
    canvas.create_text(left, height - 12, anchor="w", text=first_time,
                       fill=COLORS["subtle"], font=(FONT, 8))
    if count > 1:
        canvas.create_text(width - right, height - 12, anchor="e",
                           text=last_time, fill=COLORS["subtle"],
                           font=(FONT, 8))


def draw_distribution(event=None):
    canvas = donut_canvas
    canvas.delete("all")

    width = canvas.winfo_width()
    height = canvas.winfo_height()
    if width < 50:
        return

    size = min(width, height) - 20
    x0 = (width - size) / 2
    y0 = (height - size) / 2
    box = (x0, y0, x0 + size, y0 + size)

    legend_values["Normal"].config(text=str(normal_count))
    legend_values["Suspicious"].config(text=str(suspicious_count))

    if total_count == 0:
        canvas.create_oval(*box, outline=COLORS["surface"], width=22)
        canvas.create_text(width / 2, height / 2, text="No data",
                           fill=COLORS["muted"], font=(FONT, 11))
    else:
        suspicious_extent = 360 * suspicious_count / total_count
        canvas.create_oval(*box, outline=COLORS["green"], width=22)
        if suspicious_count == total_count:
            canvas.create_oval(*box, outline=COLORS["red"], width=22)
        elif suspicious_count:
            canvas.create_arc(*box, start=90, extent=-suspicious_extent,
                              style="arc", outline=COLORS["red"], width=22)

        canvas.create_text(width / 2, height / 2 - 10,
                           text=f"{suspicious_count / total_count * 100:.1f}%",
                           fill=COLORS["text"], font=(FONT, 18, "bold"))
        canvas.create_text(width / 2, height / 2 + 16, text="threat rate",
                           fill=COLORS["muted"], font=(FONT, 9))

    # Threat rate over the timeline window
    if timeline_points:
        recent_suspicious = sum(1 for p in timeline_points
                                if p[2] == "Suspicious")
        rate = recent_suspicious / len(timeline_points) * 100
        recent_rate_value.config(
            text=f"{rate:.1f}%",
            fg=COLORS["red"] if rate >= 50 else
            COLORS["yellow"] if rate >= 20 else COLORS["green"]
        )
        recent_rate_note.config(
            text=f"{recent_suspicious} suspicious in the last "
                 f"{len(timeline_points)} analyses"
        )
    else:
        recent_rate_value.config(text="—", fg=COLORS["muted"])
        recent_rate_note.config(text="")


timeline_canvas.bind("<Configure>", draw_timeline)
donut_canvas.bind("<Configure>", draw_distribution)


def pulse_live_dot(visible=True):
    live_dot.config(fg=COLORS["red"] if visible else COLORS["card"])
    root.after(800, pulse_live_dot, not visible)


# ==========================================================
# 12. Status bar
# ==========================================================

status_bar = tk.Frame(root, bg=COLORS["surface"])
status_bar.pack(fill="x", side="bottom", before=notebook)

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
        refresh_charts()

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
refresh_charts()
pulse_live_dot()

# Enter analyzes only on the Analyze tab (not while typing a search)
root.bind("<Return>", lambda event: analyze_traffic()
          if notebook.index("current") == 0 else None)

root.mainloop()
