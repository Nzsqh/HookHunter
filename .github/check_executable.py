"""Start the compiled application, analyse a synthetic file and check the result."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
from pathlib import Path

from PIL import ImageGrab
from pywinauto import Desktop
from pywinauto.keyboard import send_keys

sys.stdout.reconfigure(errors="replace")

sample = Path(tempfile.mkdtemp()) / "sample.txt"
sample.write_text(
    "https://discord.com/api/" + "webhooks/" + "1" * 18 + "/" + "Fake" * 17 + "\n"
    "https://pastebin.com/raw/example\n"
)

process = subprocess.Popen([str(Path("dist/HookHunter.exe").resolve())])
try:
    window = Desktop(backend="uia").window(title="HookHunter", control_type="Window")
    window.wait("visible", timeout=90)
    print("Window opened")
    window.child_window(title="Add files...", control_type="Button").invoke()
    time.sleep(3)
    send_keys(str(sample).replace("~", "{~}"), with_spaces=True)
    send_keys("{ENTER}")

    texts: list[str] = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        texts = [item.window_text() for item in window.descendants()]
        if "1 file analysed" in texts:
            break
        time.sleep(1)
    print("\n".join(text for text in texts if text.strip()))
    assert process.poll() is None, "the application stopped"
    assert "1 file analysed" in texts, "the analysis did not finish"
    assert any("Discord webhook" in text for text in texts), "webhook not shown"
    assert any("Discord_Webhook_URL" in text for text in texts), "YARA rules not loaded"
    assert not any("FakeFake" in text for text in texts), "token not masked"
    print("Executable check passed")
finally:
    ImageGrab.grab().save("screenshot-windows.png")
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], check=False)
