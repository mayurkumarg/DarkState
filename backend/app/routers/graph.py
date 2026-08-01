"""
Graph router — query and manage graph data.
Provides node/relationship access with proper error handling and validation.
"""

import logging
from typing import Optional
from fastapi import APIRouter, HTTPException, Query
from app.database.neo4j_connection import neo4j_db, Neo4jConnectionError
from app.validation import validate_scenario_name, ValidationError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/graph", tags=["graph"])


@router.get("/")
def get_graph(scenario_name: Optional[str] = None):
    """Return all nodes and relationships, optionally scoped to a scenario."""
    try:
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
            logger.debug(f"Fetching graph for scenario: {scenario_name}")
            
            nodes_query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(n)
            RETURN n.name AS id, n.name AS name, labels(n) AS labels
            """
            rels_query = """
            MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a)-[r]->(b)
            WHERE NOT b:Scenario
            RETURN a.name AS source, b.name AS target, type(r) AS type,
                   r.method_name AS method_name, r.severity AS severity
            """
            nodes = neo4j_db.run_query(nodes_query, {"scenario_name": scenario_name})
            rels  = neo4j_db.run_query(rels_query,  {"scenario_name": scenario_name})
        else:
            logger.debug("Fetching full graph (limited to 300 nodes, 500 edges)")
            
            nodes_query = """
            MATCH (n) WHERE NOT n:Scenario
            RETURN n.name AS id, n.name AS name, labels(n) AS labels
            LIMIT 300
            """
            rels_query = """
            MATCH (a)-[r]->(b)
            WHERE NOT a:Scenario AND NOT b:Scenario
            RETURN a.name AS source, b.name AS target, type(r) AS type,
                   r.method_name AS method_name, r.severity AS severity
            LIMIT 500
            """
            nodes = neo4j_db.run_query(nodes_query)
            rels  = neo4j_db.run_query(rels_query)
        
        logger.info(f"Retrieved graph: {len(nodes)} nodes, {len(rels)} edges")
        return {"nodes": nodes, "edges": rels}
        
    except ValidationError as e:
        logger.warning(f"Validation error in get_graph: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in get_graph: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in get_graph: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@router.delete("/clear")
def clear_graph():
    """Delete all nodes and relationships from the graph."""
    try:
        logger.warning("Clearing entire graph database")
        neo4j_db.run_query("MATCH (n) DETACH DELETE n")
        
        # Verify
        res = neo4j_db.run_query("MATCH (n) RETURN count(n) AS cnt")
        count = res[0]["cnt"] if res else 0
        
        logger.info(f"Graph cleared. Remaining nodes: {count}")
        return {"status": "cleared", "remaining_nodes": count}
        
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in clear_graph: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in clear_graph: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get("/node-count/{name}")
def node_count(name: str):
    """Count nodes with a specific name."""
    try:
        from app.validation import validate_identifier
        name = validate_identifier(name, "node_name")
        logger.debug(f"Counting nodes named: {name}")
        
        query = "MATCH (n {name:$name}) RETURN count(n) AS cnt"
        res = neo4j_db.run_query(query, {"name": name})
        
        count = res[0]["cnt"] if res else 0
        logger.debug(f"Found {count} nodes named {name}")
        return {"name": name, "count": count}
        
    except ValidationError as e:
        logger.warning(f"Validation error in node_count: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in node_count: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in node_count: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get("/stats")
def graph_stats(scenario_name: Optional[str] = None):
    """Get statistics about the graph."""
    try:
        if scenario_name:
            scenario_name = validate_scenario_name(scenario_name)
            logger.debug(f"Getting graph stats for scenario: {scenario_name}")
            
            stats_query = """
            MATCH (s:Scenario {name:$scenario_name})
            OPTIONAL MATCH (s)-[:CONTAINS]->(n)
            OPTIONAL MATCH (s)-[:CONTAINS]->(a)-[r]->(b)
            RETURN
                COUNT(DISTINCT n) AS node_count,
                COUNT(DISTINCT r) AS edge_count,
                COUNT(DISTINCT {label:labels(n)}) AS node_types
            """
            
            stats = neo4j_db.run_query(stats_query, {"scenario_name": scenario_name})
        else:
            logger.debug("Getting global graph stats")
            
            stats_query = """
            MATCH (n)
            WHERE NOT n:Scenario
            WITH COUNT(DISTINCT n) AS node_count
            MATCH (a)-[r]->(b)
            WHERE NOT a:Scenario AND NOT b:Scenario
            RETURN node_count, COUNT(DISTINCT r) AS edge_count
            """
            
            stats = neo4j_db.run_query(stats_query)
        
        if stats:
            logger.info(f"Graph stats retrieved: {stats[0]}")
            return stats[0]
        else:
            return {"node_count": 0, "edge_count": 0}
        
    except ValidationError as e:
        logger.warning(f"Validation error in graph_stats: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger.error(f"Neo4j error in graph_stats: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger.error(f"Unexpected error in graph_stats: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")
    except Exception as e:
        return {"error": str(e)}
