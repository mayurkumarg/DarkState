.PHONY: up down test lint backend frontend

up:
	docker-compose up --build -d

down:
	docker-compose down

test:
	cd backend && python -m pytest tests/ -v --tb=short

lint:
	cd backend && python -m flake8 app/ --max-line-length=120 --ignore=E501,W503

backend:
	cd backend && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

frontend:
	cd frontend && npm start

install:
	cd backend && pip install -r requirements.txt
	cd frontend && npm install

build:
	cd frontend && npm run build
