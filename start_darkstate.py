"""
DarkState Startup Script - Cross-platform (Mac/Windows/Linux)
Starts LocalStack, Backend, and Frontend in separate terminal processes.
"""
import subprocess
import sys
import time
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(ROOT, "backend")
FRONTEND = os.path.join(ROOT, "frontend")

IS_WIN = sys.platform == "win32"
PYTHON = sys.executable
VENV_ACTIVATE = os.path.join(BACKEND, ".venv", "Scripts" if IS_WIN else "bin", "activate")

def new_terminal(cmd, title="DarkState"):
    """Open a new terminal window and run the command."""
    if IS_WIN:
        subprocess.Popen(["cmd", "/k", f"title {title} && {cmd}"], creationflags=subprocess.CREATE_NEW_CONSOLE)
    else:
        # macOS
        escaped_cmd = cmd.replace('"', '\\"')
        apple_script = f'tell application "Terminal" to do script "{escaped_cmd}"'
        subprocess.Popen(["osascript", "-e", apple_script])

print("==========================================")
print("  Starting DarkState Development Lab")
print("==========================================\n")

# 1. LocalStack
print("Starting LocalStack...")
if IS_WIN:
    new_terminal("localstack start", "LocalStack")
else:
    new_terminal("localstack start", "LocalStack")
time.sleep(5)

# 2. Backend
print("Starting Backend...")
if IS_WIN:
    new_terminal(
        f'cd /d "{BACKEND}" && .venv\\Scripts\\activate && uvicorn app.main:app --reload',
        "DarkState Backend"
    )
else:
    new_terminal(
        f'cd "{BACKEND}" && source .venv/bin/activate && uvicorn app.main:app --reload',
        "DarkState Backend"
    )
time.sleep(3)

# 3. Frontend
print("Starting Frontend...")
if IS_WIN:
    new_terminal(f'cd /d "{FRONTEND}" && npm start', "DarkState Frontend")
else:
    new_terminal(f'cd "{FRONTEND}" && npm start', "DarkState Frontend")

print("\n==========================================")
print("  DarkState is starting up...")
print("  Backend:  http://localhost:8000/docs")
print("  Frontend: http://localhost:3000")
print("  Neo4j:    http://localhost:7474")
print("==========================================")
