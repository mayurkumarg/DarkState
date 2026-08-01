# DarkState Quick Reference Card

## 🚀 Essential Commands

### **Check System Status**
```bash
# Verify all containers running
docker compose ps

# Run all tests
python test_e2e_setup.py

# Check service health
curl http://localhost:8000/
curl http://localhost:3000/
curl http://localhost:7474/
curl http://localhost:4566/_localstack/health
```

### **View Logs**
```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f backend
docker compose logs -f neo4j
docker compose logs -f frontend
docker compose logs -f localstack

# Recent 50 lines
docker compose logs --tail 50 backend
```

### **Restart Services**
```bash
# Restart all
docker compose restart

# Restart specific
docker compose restart backend
docker compose restart neo4j

# Rebuild and restart
docker compose up --build -d backend
```

---

## 🌐 Access URLs

| Service | URL | Username | Password |
|---------|-----|----------|----------|
| Frontend | http://localhost:3000 | - | - |
| Backend API | http://localhost:8000 | - | - |
| API Docs | http://localhost:8000/docs | - | - |
| Neo4j Browser | http://localhost:7474 | neo4j | darkstate123 |
| LocalStack | http://localhost:4566 | test | test |

---

## 📝 API Quick Calls

### **Signup**
```bash
curl -X POST "http://localhost:8000/auth/signup" \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"Pass123!","name":"Test"}'
```

### **Login**
```bash
curl -X POST "http://localhost:8000/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"Pass123!"}'
```

### **Get Profile** (use token from login)
```bash
curl -X GET "http://localhost:8000/auth/me" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### **Get Scenarios**
```bash
curl -X GET "http://localhost:8000/scenarios"
```

---

## 🗄️ Database Queries

### **Neo4j - Get Node Count**
```cypher
MATCH (n) RETURN count(n) as total
```

### **Neo4j - List All Labels**
```cypher
CALL db.labels()
```

### **Neo4j - View Graph Stats**
```cypher
CALL db.stats()
```

### **LocalStack - List IAM Users**
```bash
aws iam list-users \
  --endpoint-url http://localhost:4566 \
  --region us-east-1 \
  --credentials krantcmf@gmail.com / krishna@123
```

---

## 🧪 Testing

```bash
# Full end-to-end test
python test_e2e_setup.py

# Backend tests
cd backend && pytest tests/ -v

# Specific test
pytest tests/test_auth.py::test_signup -v

# Coverage report
pytest --cov=app tests/
```

---

## 🛠️ Common Issues & Fixes

### **Backend not responding**
```bash
docker compose restart backend
docker compose logs backend
```

### **Frontend blank page**
```bash
# Check if backend is running
curl http://localhost:8000/

# Rebuild frontend
docker compose up --build -d frontend
```

### **Neo4j connection failed**
```bash
docker compose restart neo4j
docker compose logs neo4j
```

### **LocalStack IAM not working**
```bash
python setup_darkstate_lab.py
curl http://localhost:4566/_localstack/health
```

---

## 📊 File Locations

- **.env**: Root directory - Environment variables
- **docker-compose.yml**: Root directory - Services configuration
- **Backend**: `./backend/app/` - FastAPI application
- **Frontend**: `./frontend/src/` - React application
- **Tests**: `./backend/tests/` - Test files
- **Logs**: View with `docker compose logs`

---

## 🔐 Security Notes

- ✅ **Tokens expire** after 24 hours (configurable)
- ✅ **Passwords hashed** with bcrypt
- ✅ **JWT secret** in `.env` (change in production)
- ✅ **Tenant isolation** enforced in Neo4j
- ✅ **CORS enabled** for local development

---

## 📈 Performance Tips

1. **Use API Docs**: http://localhost:8000/docs for testing
2. **Monitor Logs**: `docker compose logs -f` while working
3. **Rebuild Cache**: Use `--no-cache` flag if issues persist
4. **Check Disk Space**: Ensure enough space for volumes

---

## ✅ Pre-Deployment Checklist

- [ ] All 8 tests passing
- [ ] `.env` configured correctly
- [ ] Docker containers healthy
- [ ] Neo4j accessible
- [ ] LocalStack working
- [ ] MongoDB URI valid
- [ ] JWT secret set
- [ ] No error logs

---

**Quick Verification**:
```bash
cd d:\WebDev\PROJECTS\DarkState--Attack Path Analyser
python test_e2e_setup.py
```

Expected: **8/8 tests passed ✓**
