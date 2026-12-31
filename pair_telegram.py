"""Interactive, local-only Telegram pairing. This process never receives the lab API token."""

import hmac
import msvcrt
import queue
import secrets
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk

import httpx
import qrcode

from telegram_local import PAIR, TOKEN, BotError, call, paired_chat, save_pair, send

BG = "#101923"
FG = "#f1f5fb"
HINT = "#bdcde0"
MINT = "#5ce3c4"


def connect(token, events, stop):
    try:
        with httpx.Client(timeout=10, trust_env=False) as client:
            user = call(client, token, "getMe")["username"]
            webhook = call(client, token, "getWebhookInfo")
            if webhook.get("url") or webhook.get("pending_update_count", 0) >= 95:
                raise BotError("Use a dedicated bot without a webhook or a large backlog.")
            nonce = secrets.token_urlsafe(18)
            events.put(("qr", user, nonce))
            deadline = time.monotonic() + 900
            while time.monotonic() < deadline and not stop.is_set():
                pending = call(client, token, "getUpdates", timeout=4, limit=100)
                chat = paired_chat(pending, nonce)
                if chat and not stop.is_set():
                    code = f"{secrets.randbelow(1000000):06d}"
                    send(
                        client,
                        token,
                        chat,
                        "SentinelFlow | Phone test\nEnter this code in the local pairing window only: "
                        + code,
                    )
                    events.put(("confirm", token, chat, code))
                    return
                if pending:
                    stop.wait(1.5)
            if not stop.is_set():
                events.put(("error", "QR expired. Try again."))
    except BotError as e:
        events.put(("error", str(e)))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        events.put(("error", "Pairing unavailable. Check Telegram and try again."))


class PairWindow:
    def __init__(self, window):
        self.window = window
        window.title("SentinelFlow | Telegram")
        window.configure(bg=BG)
        window.resizable(False, False)
        self.body = tk.Frame(window, bg=BG, padx=26, pady=19)
        self.body.pack()
        self.stop = threading.Event()
        self.first()

    def draw(self, heading):
        for w in self.body.winfo_children():
            w.destroy()
        self.text("SENTINELFLOW    /    TELEGRAM", 10, MINT, True)
        self.text(heading, 17, FG, True)

    def text(self, value, size=11, color=HINT, bold=False):
        obj = tk.Label(
            self.body,
            text=value,
            wraplength=430,
            justify="left",
            anchor="w",
            bg=BG,
            fg=color,
            font=("Segoe UI", size, "bold" if bold else "normal"),
        )
        obj.pack(fill="x", pady=5)
        return obj

    def button(self, title, command):
        b = tk.Button(
            self.body,
            text=title,
            bg=MINT,
            fg=BG,
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            pady=7,
            command=command,
        )
        b.pack(fill="x", pady=9)
        return b

    def paste_control(self, entry, title, validate, hint):
        status = self.text("Use the button below or press Ctrl+V.", 10)

        def paste(event=None):
            # Read locally, only on a deliberate paste. Do not print or echo the clipboard.
            try:
                value = entry.clipboard_get().strip().strip("\u200e\u200f\u2066\u2067\u2069").strip()
            except tk.TclError:
                status.configure(text="Copy the text first, then try again.", fg="#ffc681")
                return "break"
            if not validate(value):
                status.configure(text=hint, fg="#ffc681")
                return "break"
            entry.delete(0, "end")
            entry.insert(0, value)
            entry.focus_set()
            status.configure(text="Pasted successfully. The value is hidden.", fg=MINT)
            return "break"

        def shortcut(event):
            # Use the Windows virtual key even when the current layout is Hebrew.
            if event.keycode == 0x56:
                return paste()

        entry.bind("<Control-KeyPress>", shortcut)
        entry.bind("<<Paste>>", paste)
        entry.bind("<Shift-Insert>", paste)
        menu = tk.Menu(entry, tearoff=False)
        menu.add_command(label=title, command=paste)
        entry.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))
        ttk.Button(self.body, text=title, command=paste).pack(fill="x", pady=(0, 6), ipady=4)

    def first(self, error=""):
        self.stop.set()
        self.stop = threading.Event()
        self.events = queue.Queue()
        self.draw("Connect your private chat")
        self.text(
            "Create a dedicated bot with /newbot in @BotFather. Paste its token here. Keep it out of chat and screenshots."
        )
        if PAIR.exists():
            self.text("A verified pairing will replace the existing one.", "10", "#ffd178")
        if error:
            self.text(error, 10, "#ffc681")
        token = ttk.Entry(self.body, show="*", width=42, font=("Consolas", 12), exportselection=False)
        token.pack(fill="x", ipady=5, pady=8)
        token.focus_set()
        self.paste_control(
            token,
            "Paste token",
            TOKEN.fullmatch,
            "Copy just the token from BotFather, without the surrounding message.",
        )
        self.text(
            "Only alert type, severity, incident number and test messages go to Telegram. The token stays protected by Windows on this PC.",
            10,
        )

        def submit(event=None):
            value = token.get().strip()
            if not TOKEN.fullmatch(value):
                self.first("Check that you copied only the token from BotFather.")
                return
            token.delete(0, "end")
            self.draw("Checking the bot…")
            threading.Thread(target=connect, args=(value, self.events, self.stop), daemon=True).start()
            self.window.after(150, self.refresh)

        token.bind("<Return>", submit)
        self.button("Connect bot", submit)

    def refresh(self):
        try:
            state, *data = self.events.get_nowait()
        except queue.Empty:
            self.window.after(200, self.refresh)
            return
        if state == "error":
            self.first(*data)
        elif state == "qr":
            username, nonce = data
            self.draw("Scan with your phone")
            self.text(
                "Open the QR link in Telegram and tap Start in @"
                + username
                + ". The link expires in 15 minutes."
            )
            qr = qrcode.QRCode(border=4)
            qr.add_data("https://t.me/" + username + "?start=" + nonce)
            qr.make(fit=True)
            matrix = qr.get_matrix()
            k = max(3, 265 // len(matrix))
            size = k * len(matrix)
            canvas = tk.Canvas(self.body, width=size, height=size, bg="white", highlightthickness=0)
            canvas.pack(pady=6)
            for y, line in enumerate(matrix):
                for x, pixel in enumerate(line):
                    if pixel:
                        canvas.create_rectangle(k * x, k * y, k * (x + 1), k * (y + 1), width=0, fill="black")
            self.text("Alternatively send this exact command to the bot in a private chat.", 10)
            line = ttk.Entry(self.body, font=("Consolas", 11), width=42)
            line.insert(0, "/start " + nonce)
            line.config(state="readonly")
            line.pack(fill="x", ipady=5)
            self.window.after(200, self.refresh)
        elif state == "confirm":
            token, chat, code = data
            deadline = time.monotonic() + 600
            self.draw("Verify your phone")
            self.text(
                "Enter the six digits sent to your private Telegram chat. Do not share them here or in any other chat."
            )
            entry = ttk.Entry(
                self.body, width=35, font=("Consolas", 15), justify="center", show="*", exportselection=False
            )
            entry.pack(fill="x", ipady=5, pady=8)
            entry.focus_set()
            self.paste_control(
                entry,
                "Paste code",
                lambda s: len(s) == 6 and s.isascii() and s.isdigit(),
                "Copy the six digits from your private bot.",
            )
            status = self.text("The code expires in ten minutes.", 10)
            tries = 0

            def confirm(event=None):
                nonlocal tries
                tries += 1
                if time.monotonic() > deadline or tries > 5:
                    self.first("Start pairing again for a new code.")
                    return
                if not hmac.compare_digest(entry.get().strip().encode(), code.encode()):
                    entry.delete(0, "end")
                    status.configure(text="Code does not match. Try again.", fg="#ffc681")
                    return
                try:
                    save_pair(token, chat)
                except OSError:
                    self.first("Windows could not save this pairing.")
                    return
                self.draw("Phone verified")
                self.text(
                    "SentinelFlow can now deliver notifications to your private chat when the desktop notification service is running."
                )
                self.button("Done", self.window.destroy)

            entry.bind("<Return>", confirm)
            self.button("Verify and save", confirm)


def main():
    with Path(__file__).with_name(".telegram-pair.lock").open("a+b") as fp:
        try:
            fp.seek(0)
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return
        window = tk.Tk()
        app = PairWindow(window)
        window.lift()
        window.mainloop()
        app.stop.set()


if __name__ == "__main__":
    main()
