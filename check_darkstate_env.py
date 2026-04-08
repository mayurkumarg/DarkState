"""
DarkState Environment Health Check - Cross-platform (Mac/Windows/Linux)
"""
import socket
import subprocess
import sys

def check_port(host, port, label):
    try:
        with socket.create_connection((host, port), timeout=2):
            print(f"[OK]      {label} reachable at {host}:{port}")
            return True
    except Exception:
        print(f"[WARNING] {label} not reachable at {host}:{port}")
        return False

def check_command(cmd, label):
    try:
        subprocess.run(cmd, capture_output=True, check=True)
        print(f"[OK]      {label} installed")
        return True
    except Exception:
        print(f"[ERROR]   {label} not found")
        return False

print("==========================================")
print("  DarkState Environment Health Check")
print("==========================================\n")

check_command(["docker", "--version"],     "Docker")
check_command(["python3", "--version"] if sys.platform != "win32" else ["python", "--version"], "Python")
check_command(["node", "--version"],       "Node.js")
check_command(["npm", "--version"],        "npm")

print()
check_port("localhost", 4566, "LocalStack")
check_port("localhost", 7687, "Neo4j (bolt)")
check_port("localhost", 7474, "Neo4j (browser)")
check_port("localhost", 8000, "FastAPI backend")
check_port("localhost", 3000, "React frontend")

print("\n==========================================")
print("  Environment Check Complete")
print("==========================================")
