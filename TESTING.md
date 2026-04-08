Running the DarkState integration smoke tests

Prerequisites
- Neo4j running and reachable at bolt://localhost:7687. Example Docker command:

  docker run -d --name darkstate-neo4j -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/darkstate123 neo4j:4.4

- Python 3.8+ virtual environment with project dependencies installed. From project root:

  cd backend
  python -m venv .venv
  .\.venv\Scripts\activate
  pip install -r requirements.txt

Start the backend server (from project root):

  cd backend
  .\.venv\Scripts\activate
  uvicorn app.main:app --reload

Manual smoke test
- Run the provided smoke script from the repository root:

  python smoke_test.py

This script will:
- Clear the Neo4j DB
- Create two scenarios (with overlapping node names)
- List scenarios and verify isolation
- Delete one scenario and verify the other remains
- Clear the DB again

Automated pytest
- A simple pytest is included at `tests/test_api_smoke.py`.
- To run it, install `pytest` in the backend venv and run from the repository root:

  pip install pytest
  pytest -q

Notes
- The tests exercise live endpoints; ensure the backend server is running and reachable at http://localhost:8000.
- If Neo4j is not at the default bolt URL, update `backend/app/database/neo4j_connection.py` accordingly.
