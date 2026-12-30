"""Exercise only the command/JSON wrapper using native Windows PowerShell 5.1."""
import ast
import base64
import json
import os
from pathlib import Path
import subprocess


root = Path(__file__).resolve().parents[1]
source = root / "lab/extended_windows.py"
tree = ast.parse(source.read_text())
function = next(node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == "powershell")
executable = str(Path(os.environ["WINDIR"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")


def native_input(client, at, number, script, *, executable, seconds, arguments=None,
                 retry_status_timeout=False):
    result = subprocess.run([executable, *(arguments or [])], input=script, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=seconds)
    assert result.returncode == 0, result.stderr
    print(json.dumps(dict(kind="native-command-input", stdout=result.stdout)))
    return result.stdout


scope = dict(json=json, base64=base64, qga=native_input, POWERSHELL=executable)
exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec"), scope)
for body, expected in (("@{value='42'}", {"value": "42"}), ("'written'", "written")):
    actual = scope["powershell"](None, 0, body)
    assert actual == expected, (actual, expected)
print("Native command/JSON wrapper passed; this does not exercise a Windows guest or the PVE API.")
