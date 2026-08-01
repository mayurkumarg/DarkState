# DarkState Complete End-to-End Setup Guide

## ✅ Setup Status: COMPLETE & VERIFIED

All services are running and tested successfully. Your DarkState application is fully operational!

---

## 🚀 Quick Start

### 1. **Start the Application**
The Docker containers are already running. If you need to restart them:

```bash
cd d:\WebDev\PROJECTS\DarkState--Attack Path Analyser
docker compose up -d
```

### 2. **Verify Everything is Working**
Run the end-to-end test:

```bash
python test_e2e_setup.py
```

Expected output: **8/8 tests passed ✓**

---

## 🌐 Access Points

| Service | URL | Purpose |
|---------|-----|---------|
| **Frontend** | http://localhost:3000 | Main web application |
| **Backend API** | http://localhost:8000 | REST API endpoints |
| **API Docs** | http://localhost:8000/docs | Interactive Swagger documentation |
| **OpenAPI JSON** | http://localhost:8000/openapi.json | API specification |
| **Neo4j Browser** | http://localhost:7474 | Graph database UI |
| **LocalStack** | http://localhost:4566 | Simulated AWS services |

---

## 📋 System Components

### **1. Frontend (React + Nginx)**
- **Status**: ✅ Running on port 3000
- **Container**: `darkstate-frontend`
- **Purpose**: User-facing web interface

### **2. Backend (FastAPI)**
- **Status**: ✅ Running on port 8000
- **Container**: `darkstate-backend`
- **Endpoints**: 
  - `/auth/*` - Authentication (signup, login, profile)
  - `/scenarios/*` - Scenario management
  - `/cloud/*` - AWS cloud integration
  - `/analysis/*` - Attack path analysis
  - `/graph/*` - Graph queries

### **3. Neo4j Database**
- **Status**: ✅ Running on ports 7474 (HTTP), 7687 (Bolt)
- **Container**: `darkstate-neo4j`
- **Credentials**: 
  - User: `neo4j`
  - Password: `darkstate123`

### **4. LocalStack (AWS Simulation)**
- **Status**: ✅ Running on port 4566
- **Container**: `darkstate-localstack`
- **Services**: IAM, STS
- **Test Data**: 
  - User: `DevUser`
  - Roles: `SupportRole`, `AdminRole`

### **5. MongoDB Atlas**
- **Status**: ✅ Cloud-based (configured in `.env`)
- **Purpose**: User authentication and profile storage
- **Usage**: Automatic via backend

---

## 🔐 Authentication Flow

### **Signup**
```bash
curl -X POST "http://localhost:8000/auth/signup" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "SecurePassword123!",
    "name": "John Doe"
  }'
```

**Response:**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "tenant_id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "name": "John Doe"
}
```

### **Login**
```bash
curl -X POST "http://localhost:8000/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "SecurePassword123!"
  }'
```

### **Get Profile**
```bash
curl -X GET "http://localhost:8000/auth/me" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

---

## 📊 API Testing

### **Using Swagger UI**
1. Open http://localhost:8000/docs
2. Click on any endpoint to expand it
3. Click "Try it out" to test
4. Fill in parameters and click "Execute"

### **Using curl**

**Get all scenarios:**
```bash
curl -X GET "http://localhost:8000/scenarios"
```

**Get API documentation:**
```bash
curl -X GET "http://localhost:8000/docs"
```

---

## 🗄️ Database Management

### **Neo4j Browser**
1. Open http://localhost:7474
2. Default connection uses `bolt://localhost:7687`
3. Username: `neo4j`
4. Password: `darkstate123`

**Sample Cypher queries:**
```cypher
// List all labels
CALL db.labels()

// Count nodes by label
MATCH (n) RETURN labels(n), count(*) as count

// View graph statistics
CALL db.stats()
```

---

## ⚙️ Configuration

### **.env File**
Located at: `d:\WebDev\PROJECTS\DarkState--Attack Path Analyser\.env`

Key variables:
- `NEO4J_URI` - Graph database connection
- `MONGO_URI` - MongoDB Atlas connection
- `JWT_SECRET` - Token signing key
- `LOCALSTACK_URL` - AWS mock endpoint
- `REACT_APP_API_URL` - Frontend API endpoint

### **Docker Compose**
Located at: `docker-compose.yml`

Services defined:
- `neo4j` - Graph database
- `localstack` - AWS simulator
- `backend` - FastAPI application
- `frontend` - React application

---

## 🧪 Running Tests

### **End-to-End Setup Test**
```bash
python test_e2e_setup.py
```

Tests performed:
✓ Backend health check
✓ Frontend health check
✓ Neo4j connectivity
✓ LocalStack AWS integration
✓ API documentation
✓ User signup flow
✓ User login flow
✓ User profile retrieval

### **Run Specific Test Files**
```bash
# Backend tests
cd backend
pytest tests/test_auth.py -v
pytest tests/test_scenarios.py -v
pytest tests/test_analysis.py -v

# Frontend tests (if configured)
cd frontend
npm test
```

---

## 🛠️ Useful Commands

### **Docker Operations**
```bash
# View all services status
docker compose ps

# View logs
docker compose logs -f backend        # Follow backend logs
docker compose logs -f neo4j          # Follow Neo4j logs
docker compose logs frontend          # View frontend logs

# Stop services
docker compose down

# Restart services
docker compose restart

# Rebuild and restart
docker compose up --build -d

# Remove everything (including volumes)
docker compose down -v
```

### **Database Operations**
```bash
# Connect to Neo4j via command line
docker compose exec neo4j cypher-shell \
  -u neo4j -p darkstate123 \
  "MATCH (n) RETURN count(n)"

# Connect to MongoDB
# Already configured in backend, accessible via MongoDB Atlas connection string
```

### **LocalStack Operations**
```bash
# List IAM users
aws iam list-users \
  --endpoint-url http://localhost:4566 \
  --region us-east-1 \
  --credentials krantcmf@gmail.com / krishna@123

# Create new IAM role
aws iam create-role \
  --role-name MyRole \
  --assume-role-policy-document file://trust-policy.json \
  --endpoint-url http://localhost:4566
```

---

## 📝 Development Workflow

### **1. Make Changes to Backend**
```bash
# Edit files in backend/
# Docker will auto-reload on save (uvicorn --reload)
```

### **2. Make Changes to Frontend**
```bash
# Edit files in frontend/src/
# React will hot-reload
# Or rebuild: docker compose build frontend && docker compose up -d
```

### **3. Run Tests After Changes**
```bash
python test_e2e_setup.py
```

### **4. View Logs**
```bash
docker compose logs -f [service]
```

---

## 🐛 Troubleshooting

### **Backend not responding**
```bash
# Check logs
docker compose logs backend

# Restart backend
docker compose restart backend

# Rebuild if needed
docker compose up --build -d backend
```

### **Frontend blank page**
```bash
# Check frontend logs
docker compose logs frontend

# Verify backend is running
curl http://localhost:8000/

# Rebuild frontend
docker compose up --build -d frontend
```

### **Neo4j connection errors**
```bash
# Check Neo4j health
docker compose exec neo4j cypher-shell \
  -u neo4j -p darkstate123 "RETURN 1"

# View Neo4j logs
docker compose logs neo4j
```

### **LocalStack not working**
```bash
# Verify LocalStack is healthy
curl http://localhost:4566/_localstack/health

# Restart LocalStack
docker compose restart localstack

# Run setup script again
python setup_darkstate_lab.py
```

---

## 📚 File Structure

```
DarkState--Attack Path Analyser/
├── .env                              # Environment variables
├── docker-compose.yml                # Service configuration
├── setup_darkstate_lab.py            # IAM setup script
├── test_e2e_setup.py                 # End-to-end test (CREATED)
│
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI app entry
│   │   ├── routers/
│   │   │   ├── auth.py              # Authentication endpoints
│   │   │   ├── scenarios.py         # Scenario management
│   │   │   ├── cloud.py             # AWS integration
│   │   │   ├── analysis.py          # Attack path analysis
│   │   │   └── graph.py             # Graph operations
│   │   ├── services/
│   │   │   ├── cloud_collector.py   # AWS data collection
│   │   │   └── scenario_builder.py  # Scenario creation
│   │   ├── database/
│   │   │   ├── mongo_connection.py  # MongoDB client
│   │   │   └── neo4j_connection.py  # Neo4j client
│   │   └── config.py                # Configuration
│   ├── requirements.txt              # Python dependencies
│   ├── Dockerfile                   # Container image
│   └── tests/                       # Test files
│
├── frontend/
│   ├── src/
│   │   ├── components/              # React components
│   │   ├── pages/                   # Page components
│   │   ├── services/                # API services
│   │   ├── App.js                   # Main app
│   │   └── index.js                 # Entry point
│   ├── package.json                 # Node dependencies
│   ├── Dockerfile                   # Container image
│   └── public/                      # Static files
│
├── README.md                        # Main documentation
├── ARCHITECTURE.md                  # System architecture
└── TESTING.md                       # Testing guide
```

---

## ✨ Key Features Enabled

- ✅ **Multi-tenant architecture** - Each user has isolated workspace
- ✅ **JWT authentication** - Secure token-based auth
- ✅ **AWS IAM simulation** - LocalStack for testing
- ✅ **Graph database** - Neo4j for relationship mapping
- ✅ **Real MongoDB** - Atlas for user data
- ✅ **REST API** - Full CRUD operations
- ✅ **Interactive UI** - React frontend
- ✅ **API documentation** - Swagger/OpenAPI

---

## 📞 Next Steps

1. **Access the application**: http://localhost:3000
2. **Create a test account** with the signup form
3. **Configure AWS credentials** (use test credentials from `.env`)
4. **Analyze attack paths** by connecting your AWS account
5. **View detailed reports** with remediation suggestions

---

## 📖 Additional Resources

- [README.md](README.md) - Project overview
- [ARCHITECTURE.md](ARCHITECTURE.md) - System design
- [API_RESULTS.md](API_RESULTS.md) - API examples
- [TESTING.md](TESTING.md) - Comprehensive testing guide
- [Swagger UI](http://localhost:8000/docs) - Interactive API testing

---

## ✅ Setup Verification Checklist

- ✅ Docker containers running
- ✅ Backend API responding (port 8000)
- ✅ Frontend serving (port 3000)
- ✅ Neo4j database connected (port 7687)
- ✅ LocalStack AWS simulator running (port 4566)
- ✅ MongoDB Atlas configured
- ✅ Test IAM data initialized
- ✅ Authentication working
- ✅ All 8 tests passing

**Status**: 🟢 **FULLY OPERATIONAL**

---

**Last Updated**: May 21, 2026  
**Setup Completion Time**: ~5 minutes  
**Next Test Run**: `python test_e2e_setup.py`
