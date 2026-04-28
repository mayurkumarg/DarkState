@echo off

echo ==========================================
echo     Starting DarkState Development Lab
echo ==========================================
echo.

echo Starting LocalStack...
start cmd /k "localstack start -d"

timeout /t 5 >nul

echo Starting Backend Server...
start cmd /k "cd backend && venv\Scripts\activate && uvicorn app.main:app --reload"

timeout /t 3 >nul

echo Starting Frontend...
start cmd /k "cd frontend && npm start"

echo.
echo ==========================================
echo DarkState environment starting...
echo Wait a few seconds for services to boot.
echo ==========================================