"""
Production-grade Neo4j connection management with error handling and logging.
Implements connection pooling, retry logic, and comprehensive error reporting.
"""

import logging
from typing import List, Dict, Any, Optional
from neo4j import GraphDatabase, exceptions
from neo4j.exceptions import ServiceUnavailable, TransactionError, Neo4jError
from app.config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD

logger = logging.getLogger(__name__)


class Neo4jConnectionError(Exception):
    """Custom exception for Neo4j connection issues."""
    pass


class Neo4jConnection:
    """
    Production-grade Neo4j connection with pooling, retry logic, and error handling.
    """

    def __init__(self, max_retries: int = 3, connection_timeout: float = 30.0):
        """
        Initialize Neo4j connection.
        
        Args:
            max_retries: Maximum number of connection retries
            connection_timeout: Connection timeout in seconds
        """
        self.driver = None
        self.max_retries = max_retries
        self.connection_timeout = connection_timeout
        self._connect()

    def _connect(self):
        """Establish connection to Neo4j with retry logic."""
        attempt = 0
        last_error = None
        
        while attempt < self.max_retries:
            try:
                logger.info(f"Attempting Neo4j connection (attempt {attempt + 1}/{self.max_retries})")
                
                self.driver = GraphDatabase.driver(
                    NEO4J_URI,
                    auth=(NEO4J_USER, NEO4J_PASSWORD),
                    connection_timeout=self.connection_timeout,
                    encrypted=False  # Set to True for production with certificates
                )
                
                # Test connection
                with self.driver.session() as session:
                    session.run("RETURN 1")
                
                logger.info(f"Neo4j connected successfully to {NEO4J_URI}")
                return
                
            except (ServiceUnavailable, Neo4jError) as e:
                last_error = e
                attempt += 1
                logger.warning(f"Neo4j connection failed (attempt {attempt}/{self.max_retries}): {e}")
                
                if attempt < self.max_retries:
                    import time
                    time.sleep(2 ** attempt)  # Exponential backoff
        
        error_msg = f"Failed to connect to Neo4j at {NEO4J_URI} after {self.max_retries} attempts: {last_error}"
        logger.error(error_msg)
        raise Neo4jConnectionError(error_msg)

    def close(self):
        """Close the connection to Neo4j."""
        if self.driver:
            self.driver.close()
            logger.info("Neo4j connection closed")

    def run_query(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """
        Execute a Cypher query with error handling.
        
        Args:
            query: Cypher query string
            parameters: Query parameters dict
            
        Returns:
            List of result records as dictionaries
            
        Raises:
            Neo4jConnectionError: If connection fails
            ValueError: If query or parameters are invalid
        """
        if not query or not isinstance(query, str):
            raise ValueError("Query must be a non-empty string")
        
        if parameters and not isinstance(parameters, dict):
            raise ValueError("Parameters must be a dictionary")
        
        if not self.driver:
            raise Neo4jConnectionError("Neo4j driver not initialized. Connection failed.")
        
        try:
            with self.driver.session() as session:
                result = session.run(query, parameters or {})
                records = [dict(record) for record in result]
                logger.debug(f"Query executed successfully, returned {len(records)} records")
                return records
                
        except TransactionError as e:
            logger.error(f"Transaction error executing query: {e}")
            logger.debug(f"Query: {query}")
            logger.debug(f"Parameters: {parameters}")
            raise Neo4jConnectionError(f"Transaction failed: {e}")
            
        except ServiceUnavailable as e:
            logger.error(f"Neo4j service unavailable: {e}")
            raise Neo4jConnectionError(f"Neo4j service unavailable: {e}")
            
        except Neo4jError as e:
            logger.error(f"Neo4j error: {e}")
            logger.debug(f"Query: {query}")
            logger.debug(f"Parameters: {parameters}")
            raise Neo4jConnectionError(f"Neo4j error: {e}")
            
        except Exception as e:
            logger.error(f"Unexpected error executing query: {e}")
            raise Neo4jConnectionError(f"Unexpected error: {e}")

    def is_connected(self) -> bool:
        """Check if connection is active."""
        if not self.driver:
            return False
        try:
            with self.driver.session() as session:
                session.run("RETURN 1")
            return True
        except Exception as e:
            logger.warning(f"Connection check failed: {e}")
            return False

    def get_server_info(self) -> Optional[Dict[str, Any]]:
        """Get Neo4j server information."""
        try:
            with self.driver.session() as session:
                info = session.run("CALL dbms.components()").single()
                if info:
                    return dict(info)
        except Exception as e:
            logger.warning(f"Could not retrieve server info: {e}")
        return None


# Global singleton connection
_neo4j_db_instance: Optional[Neo4jConnection] = None


def get_neo4j_connection() -> Neo4jConnection:
    """Get or initialize the global Neo4j connection."""
    global _neo4j_db_instance
    
    if _neo4j_db_instance is None:
        try:
            _neo4j_db_instance = Neo4jConnection()
        except Neo4jConnectionError as e:
            logger.error(f"Failed to initialize Neo4j connection: {e}")
            # Create a dummy instance that will fail on queries
            # This allows the app to start but fail gracefully
            _neo4j_db_instance = Neo4jConnection.__new__(Neo4jConnection)
            _neo4j_db_instance.driver = None
            _neo4j_db_instance.max_retries = 3
            _neo4j_db_instance.connection_timeout = 30.0
    
    return _neo4j_db_instance


# Create global connection instance
neo4j_db = get_neo4j_connection()
