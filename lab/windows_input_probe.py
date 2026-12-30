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
for name in ("runtime_observation", "graceful_shutdown"):
    node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
    if name == "runtime_observation":
        body = next(statement.value.value for statement in node.body
                    if isinstance(statement, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "script"
                            for target in statement.targets))
    else:
        body = next(call.args[2].value for call in ast.walk(node)
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                    and call.func.id == "powershell")
    encoded = base64.b64encode(body.encode("utf-8")).decode("ascii")
    validator = ("$s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "')); "
        "$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseInput($s,[ref]$t,[ref]$e)|Out-Null; "
        "if($e.Count){throw ($e|Out-String)}; 'parsed'")
    assert scope["powershell"](None, 0, validator) == "parsed", name
    print("Native PowerShell parser passed: " + name + "; the diagnostic/shutdown body was not executed.")
print("Native command/JSON wrapper passed; this does not exercise a Windows guest or the PVE API.")
