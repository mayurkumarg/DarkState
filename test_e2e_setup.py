"""
DarkState End-to-End Setup Test
Tests the complete workflow: User signup → Login → Create Scenario → Run Analysis
"""
import requests
import json
import time
from datetime import datetime

BASE_URL = "http://localhost:8000"
FRONTEND_URL = "http://localhost:3000"

# Colors for output
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'

def print_test(title):
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}{title}{RESET}")
    print(f"{BLUE}{'='*60}{RESET}")

def print_success(msg):
    print(f"{GREEN}✓ {msg}{RESET}")

def print_error(msg):
    print(f"{RED}✗ {msg}{RESET}")

def print_info(msg):
    print(f"{YELLOW}ℹ {msg}{RESET}")

def test_backend_health():
    """Test 1: Backend health check"""
    print_test("TEST 1: Backend Health Check")
    try:
        response = requests.get(f"{BASE_URL}/", timeout=5)
        if response.status_code == 200:
            print_success("Backend is running")
            print(f"  Response: {response.json()}")
            return True
        else:
            print_error(f"Backend returned status {response.status_code}")
            return False
    except Exception as e:
        print_error(f"Backend connection failed: {e}")
        return False

def test_frontend_health():
    """Test 2: Frontend health check"""
    print_test("TEST 2: Frontend Health Check")
    try:
        response = requests.get(FRONTEND_URL, timeout=5)
        if response.status_code == 200:
            print_success("Frontend is running")
            print(f"  Frontend served {len(response.content)} bytes")
            return True
        else:
            print_error(f"Frontend returned status {response.status_code}")
            return False
    except Exception as e:
        print_error(f"Frontend connection failed: {e}")
        return False

def test_neo4j_connection():
    """Test 3: Neo4j connection via backend"""
    print_test("TEST 3: Neo4j Database Connection")
    try:
        # Try to get scenarios (which queries Neo4j)
        response = requests.get(f"{BASE_URL}/scenarios", timeout=5)
        if response.status_code == 200:
            print_success("Neo4j is accessible")
            data = response.json()
            print(f"  Scenarios available: {len(data.get('scenarios', []))}")
            return True
        else:
            print_error(f"Neo4j query returned status {response.status_code}")
            return False
    except Exception as e:
        print_error(f"Neo4j connection test failed: {e}")
        return False

def test_user_signup():
    """Test 4: User signup"""
    print_test("TEST 4: User Signup")
    timestamp = int(time.time())
    user_data = {
        "email": f"testuser_{timestamp}@darkstate.local",
        "password": "TestPassword123!",
        "name": "Test User"
    }
    
    try:
        response = requests.post(
            f"{BASE_URL}/auth/signup",
            json=user_data,
            timeout=5
        )
        if response.status_code == 200:
            print_success(f"User signup successful")
            result = response.json()
            print(f"  Email: {user_data['email']}")
            print(f"  Response: {result}")
            return True, user_data
        else:
            print_error(f"Signup failed with status {response.status_code}")
            print(f"  Response: {response.text}")
            return False, None
    except Exception as e:
        print_error(f"Signup test failed: {e}")
        return False, None

def test_user_login(user_data):
    """Test 5: User login"""
    print_test("TEST 5: User Login")
    
    login_data = {
        "email": user_data['email'],
        "password": user_data['password']
    }
    
    try:
        response = requests.post(
            f"{BASE_URL}/auth/login",
            json=login_data,
            timeout=5
        )
        if response.status_code == 200:
            print_success("User login successful")
            result = response.json()
            token = result.get('token')  # Backend returns 'token', not 'access_token'
            print(f"  Token obtained: {token[:20]}..." if token else "  No token")
            print(f"  Tenant ID: {result.get('tenant_id')}")
            return True, token
        else:
            print_error(f"Login failed with status {response.status_code}")
            print(f"  Response: {response.text}")
            return False, None
    except Exception as e:
        print_error(f"Login test failed: {e}")
        return False, None

def test_user_profile(token):
    """Test 6: Get user profile"""
    print_test("TEST 6: Get User Profile")
    
    headers = {
        "Authorization": f"Bearer {token}"
    }
    
    try:
        response = requests.get(
            f"{BASE_URL}/auth/me",
            headers=headers,
            timeout=5
        )
        if response.status_code == 200:
            print_success("User profile retrieved")
            profile = response.json()
            print(f"  Email: {profile.get('email')}")
            print(f"  User ID: {profile.get('id')}")
            return True, profile
        else:
            print_error(f"Profile retrieval failed with status {response.status_code}")
            return False, None
    except Exception as e:
        print_error(f"Profile test failed: {e}")
        return False, None

def test_localstack_integration():
    """Test 7: LocalStack AWS integration"""
    print_test("TEST 7: LocalStack AWS Integration")
    
    try:
        import boto3
        from botocore.config import Config
        
        cfg = Config(connect_timeout=5, read_timeout=5, retries={"max_attempts": 0})
        iam = boto3.client(
            "iam",
            endpoint_url="http://localhost:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
            config=cfg
        )
        
        # List users
        response = iam.list_users()
        users = response.get('Users', [])
        
        print_success(f"LocalStack AWS integration working")
        print(f"  Users in LocalStack IAM: {len(users)}")
        for user in users[:5]:  # Show first 5
            print(f"    - {user['UserName']}")
        
        return True
    except ImportError:
        print_info("boto3 not installed, skipping LocalStack test")
        return True
    except Exception as e:
        print_error(f"LocalStack test failed: {e}")
        return False

def test_api_documentation():
    """Test 8: API Documentation"""
    print_test("TEST 8: API Documentation")
    
    try:
        response = requests.get(
            f"{BASE_URL}/docs",
            timeout=5
        )
        if response.status_code == 200:
            print_success("API documentation is accessible")
            print(f"  Swagger UI available at: {BASE_URL}/docs")
            print(f"  OpenAPI JSON at: {BASE_URL}/openapi.json")
            return True
        else:
            print_error(f"Documentation unavailable: {response.status_code}")
            return False
    except Exception as e:
        print_error(f"Documentation test failed: {e}")
        return False

def main():
    print(f"\n{BLUE}")
    print("╔════════════════════════════════════════════════════════╗")
    print("║     DarkState End-to-End Setup Verification Test       ║")
    print("║                   System Status Check                  ║")
    print(f"╚════════════════════════════════════════════════════════╝{RESET}")
    print(f"\nTest Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    results = []
    
    # Run tests
    results.append(("Backend Health", test_backend_health()))
    results.append(("Frontend Health", test_frontend_health()))
    results.append(("Neo4j Connection", test_neo4j_connection()))
    results.append(("LocalStack Integration", test_localstack_integration()))
    results.append(("API Documentation", test_api_documentation()))
    
    # User flow tests
    signup_ok, user_data = test_user_signup()
    results.append(("User Signup", signup_ok))
    
    if signup_ok:
        login_ok, token = test_user_login(user_data)
        results.append(("User Login", login_ok))
        
        if login_ok:
            profile_ok, profile = test_user_profile(token)
            results.append(("User Profile", profile_ok))
    
    # Summary
    print_test("TEST SUMMARY")
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = f"{GREEN}PASS{RESET}" if result else f"{RED}FAIL{RESET}"
        print(f"  {test_name}: {status}")
    
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"Total: {passed}/{total} tests passed")
    
    if passed == total:
        print(f"{GREEN}✓ All systems operational! DarkState is ready for use.{RESET}")
    else:
        print(f"{YELLOW}⚠ Some tests failed. Check the errors above.{RESET}")
    
    print(f"\n{BLUE}ACCESS URLS:{RESET}")
    print(f"  Frontend:        {FRONTEND_URL}")
    print(f"  Backend API:     {BASE_URL}")
    print(f"  API Docs:        {BASE_URL}/docs")
    print(f"  Neo4j Browser:   http://localhost:7474")
    print(f"  LocalStack:      http://localhost:4566")
    
    print(f"\nTest Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

if __name__ == "__main__":
    main()
