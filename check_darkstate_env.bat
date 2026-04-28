@echo off

echo ==========================================
echo   DarkState Environment Health Check
echo ==========================================
echo.

echo Checking Docker installation...
docker --version >nul 2>&1
if %errorlevel%==0 (
    echo [OK] Docker installed
) else (
    echo [ERROR] Docker not installed
)

echo.
echo Checking Docker daemon...
docker ps >nul 2>&1
if %errorlevel%==0 (
    echo [OK] Docker daemon running
) else (
    echo [ERROR] Docker daemon not running
)

echo.
echo Checking LocalStack container...
docker ps | findstr localstack >nul
if %errorlevel%==0 (
    echo [OK] LocalStack running
) else (
    echo [WARNING] LocalStack not running
)

echo.
echo Checking AWS CLI installation...
where aws >nul 2>&1
if %errorlevel%==0 (
    echo [OK] AWS CLI installed
) else (
    echo [ERROR] AWS CLI not installed
)

echo.
echo Checking Neo4j (port 7687)...
netstat -ano | findstr :7687 >nul
if %errorlevel%==0 (
    echo [OK] Neo4j running
) else (
    echo [WARNING] Neo4j not running
)

echo.
echo Checking FastAPI backend (port 8000)...
netstat -ano | findstr :8000 >nul
if %errorlevel%==0 (
    echo [OK] Backend running
) else (
    echo [WARNING] Backend not running
)

echo.
echo Checking React frontend (port 3000)...
netstat -ano | findstr :3000 >nul
if %errorlevel%==0 (
    echo [OK] Frontend running
) else (
    echo [WARNING] Frontend not running
)

echo.
echo ==========================================
echo   Environment Check Complete
echo ==========================================

pause