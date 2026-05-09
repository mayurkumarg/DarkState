import requests
import json
import time

BASE_URL = "http://localhost:8000"

scenario = {
    "scenario_name": "AssumeRoleChainScenario",
    "nodes": [
        {"type": "User", "name": "InitialUser"},
        {"type": "Role", "name": "IntermediateRole"},
        {"type": "Role", "name": "TargetAdminRole"},
        {"type": "Resource", "name": "SensitiveData", "resource_type": "S3"}
    ],
    "relationships": [
        {"from": "InitialUser", "to": "IntermediateRole", "type": "CAN_ASSUME"},
        {"from": "IntermediateRole", "to": "TargetAdminRole", "type": "CAN_ASSUME"},
        {"from": "TargetAdminRole", "to": "SensitiveData", "type": "CAN_ACCESS"}
    ]
}

def run_test():
    print("--- 1. Building Scenario ---")
    resp = requests.post(f"{BASE_URL}/scenario/build", json=scenario)
    print(resp.json())
    
    print("\n--- 2. Getting Attack Path ---")
    # Using endpoints as defined in backend/app/routers/ (assumed from architecture)
    # common pattern: /analysis/attack-path?source=InitialUser&target=SensitiveData
    resp = requests.get(f"{BASE_URL}/attack-path?source=InitialUser&target=SensitiveData")
    print("Attack Path:", resp.json())

    print("\n--- 3. Getting Blast Radius ---")
    # common pattern: /analysis/blast-radius?node=InitialUser
    resp = requests.get(f"{BASE_URL}/blast-radius?node=InitialUser")
    print("Blast Radius:", resp.json())

    print("\n--- 4. Getting Min-Cut ---")
    # common pattern: /analysis/min-cut?source=InitialUser&target=SensitiveData
    resp = requests.get(f"{BASE_URL}/min-cut?source=InitialUser&target=SensitiveData")
    print("Min-Cut:", resp.json())

if __name__ == "__main__":
    try:
        run_test()
    except Exception as e:
        print(f"Error: {e}")
        print("Make sure the backend is running at http://localhost:8000")
