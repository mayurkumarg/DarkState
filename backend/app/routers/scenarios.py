from fastapi import APIRouter
from app.database.neo4j_connection import neo4j_db
from app.services.scenario_builder import ScenarioBuilder
from app.models.schemas import ScenarioRequest

router = APIRouter()
builder = ScenarioBuilder()

# ── EnterpriseAttack demo data (kept server-side) ─────────────────────────────
_ENTERPRISE_DEMO = {
    "scenario_name": "EnterpriseAttack",
    "nodes": [
        # Users
        {"type":"User","name":"DevUser"},{"type":"User","name":"DataScientist"},
        {"type":"User","name":"Contractor"},{"type":"User","name":"MLEngineer"},
        {"type":"User","name":"DBAdmin"},{"type":"User","name":"SecurityAuditor"},
        {"type":"User","name":"BackendDev"},{"type":"User","name":"FrontendDev"},
        {"type":"User","name":"InternUser"},{"type":"User","name":"PipelineUser"},
        {"type":"User","name":"AnalyticsUser"},{"type":"User","name":"GlueUser"},
        # Roles
        {"type":"Role","name":"DevRole"},{"type":"Role","name":"SeniorDevRole"},
        {"type":"Role","name":"LeadDevRole"},{"type":"Role","name":"BackendDevRole"},
        {"type":"Role","name":"FrontendDevRole"},{"type":"Role","name":"FullStackRole"},
        {"type":"Role","name":"DataRole"},{"type":"Role","name":"DataScienceRole"},
        {"type":"Role","name":"MLRole"},{"type":"Role","name":"MLEngineerRole"},
        {"type":"Role","name":"AnalyticsRole"},{"type":"Role","name":"LambdaBasicRole"},
        {"type":"Role","name":"LambdaExecutionRole"},{"type":"Role","name":"LambdaAdminRole"},
        {"type":"Role","name":"LambdaS3Role"},{"type":"Role","name":"EC2InstanceProfileRole"},
        {"type":"Role","name":"EC2AdminRole"},{"type":"Role","name":"EC2ReadRole"},
        {"type":"Role","name":"GlueServiceRole"},{"type":"Role","name":"GlueDevRole"},
        {"type":"Role","name":"GlueAdminRole"},{"type":"Role","name":"SageMakerBasicRole"},
        {"type":"Role","name":"SageMakerNotebookRole"},{"type":"Role","name":"SageMakerAdminRole"},
        {"type":"Role","name":"CFNReadRole"},{"type":"Role","name":"CFNDeployRole"},
        {"type":"Role","name":"CFNAdminRole"},{"type":"Role","name":"DataPipelineRole"},
        {"type":"Role","name":"DataPipelineAdminRole"},{"type":"Role","name":"CodeStarRole"},
        {"type":"Role","name":"CodeStarOwnerRole"},{"type":"Role","name":"SecurityAuditRole"},
        {"type":"Role","name":"ReadOnlyRole"},{"type":"Role","name":"PowerUserRole"},
        {"type":"Role","name":"DBReadRole"},{"type":"Role","name":"DBWriteRole"},
        {"type":"Role","name":"DBAdminRole"},{"type":"Role","name":"CrossAccountRole"},
        {"type":"Role","name":"ExternalAuditorRole"},{"type":"Role","name":"S3ReadRole"},
        {"type":"Role","name":"S3WriteRole"},{"type":"Role","name":"S3AdminRole"},
        {"type":"Role","name":"SecretsManagerRole"},{"type":"Role","name":"LoggingRole"},
        {"type":"Role","name":"MonitoringRole"},{"type":"Role","name":"PolicyManagerRole"},
        {"type":"Role","name":"IAMPowerRole"},{"type":"Role","name":"EC2DeployRole"},
        {"type":"Role","name":"LambdaDeployRole"},{"type":"Role","name":"GlueDeployRole"},
        {"type":"Role","name":"CFNDeployerRole"},{"type":"Role","name":"PipelineDeployRole"},
        {"type":"Role","name":"SageMakerDeployRole"},{"type":"Role","name":"UserManagerRole"},
        {"type":"Role","name":"GroupManagerRole"},{"type":"Role","name":"InlineWriterRole"},
        {"type":"Role","name":"CodeStarDeployRole"},{"type":"Role","name":"AdminRole"},
        {"type":"Role","name":"SuperAdminRole"},{"type":"Role","name":"RootEquivalentRole"},
        {"type":"Role","name":"ContractorRole"},{"type":"Role","name":"InternRole"},
        # Resources
        {"type":"Resource","name":"prod-data-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"ml-training-data","resource_type":"S3Bucket"},
        {"type":"Resource","name":"customer-pii-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"audit-logs-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"deployment-artifacts","resource_type":"S3Bucket"},
        {"type":"Resource","name":"backup-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"analytics-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"secrets-backup-bucket","resource_type":"S3Bucket"},
        {"type":"Resource","name":"data-processor-lambda","resource_type":"Lambda"},
        {"type":"Resource","name":"auth-lambda","resource_type":"Lambda"},
        {"type":"Resource","name":"admin-lambda","resource_type":"Lambda"},
        {"type":"Resource","name":"report-generator-lambda","resource_type":"Lambda"},
        {"type":"Resource","name":"users-table","resource_type":"DynamoDB"},
        {"type":"Resource","name":"sessions-table","resource_type":"DynamoDB"},
        {"type":"Resource","name":"audit-table","resource_type":"DynamoDB"},
        {"type":"Resource","name":"db-credentials","resource_type":"SecretsManager"},
        {"type":"Resource","name":"api-keys-secret","resource_type":"SecretsManager"},
        {"type":"Resource","name":"admin-credentials","resource_type":"SecretsManager"},
        {"type":"Resource","name":"prod-server","resource_type":"EC2Instance"},
        {"type":"Resource","name":"bastion-host","resource_type":"EC2Instance"},
        {"type":"Resource","name":"build-server","resource_type":"EC2Instance"},
        {"type":"Resource","name":"ml-notebook-prod","resource_type":"SageMakerNotebook"},
        {"type":"Resource","name":"ml-notebook-dev","resource_type":"SageMakerNotebook"},
        {"type":"Resource","name":"etl-dev-endpoint","resource_type":"GlueEndpoint"},
        {"type":"Resource","name":"data-catalog","resource_type":"GlueCatalog"},
        {"type":"Resource","name":"infra-stack","resource_type":"CFNStack"},
    ],
    "relationships": [
        {"from":"DevUser","to":"DevRole"},{"from":"DevUser","to":"SeniorDevRole"},
        {"from":"DataScientist","to":"DataRole"},{"from":"DataScientist","to":"DataScienceRole"},
        {"from":"Contractor","to":"ContractorRole"},{"from":"MLEngineer","to":"MLRole"},
        {"from":"MLEngineer","to":"MLEngineerRole"},{"from":"DBAdmin","to":"DBReadRole"},
        {"from":"DBAdmin","to":"DBWriteRole"},{"from":"SecurityAuditor","to":"SecurityAuditRole"},
        {"from":"SecurityAuditor","to":"ReadOnlyRole"},{"from":"BackendDev","to":"BackendDevRole"},
        {"from":"BackendDev","to":"DevRole"},{"from":"FrontendDev","to":"FrontendDevRole"},
        {"from":"FrontendDev","to":"ReadOnlyRole"},{"from":"InternUser","to":"InternRole"},
        {"from":"InternUser","to":"ReadOnlyRole"},{"from":"PipelineUser","to":"DataPipelineRole"},
        {"from":"AnalyticsUser","to":"AnalyticsRole"},{"from":"GlueUser","to":"GlueServiceRole"},
        {"from":"GlueUser","to":"DataRole"},
        # Attack paths
        {"from":"DevRole","to":"SeniorDevRole"},{"from":"SeniorDevRole","to":"LeadDevRole"},
        {"from":"LeadDevRole","to":"PolicyManagerRole"},
        {"from":"PolicyManagerRole","to":"AdminRole","type":"CAN_ESCALATE","method_id":1},
        {"from":"ContractorRole","to":"EC2ReadRole"},{"from":"EC2ReadRole","to":"EC2DeployRole"},
        {"from":"EC2DeployRole","to":"EC2InstanceProfileRole","type":"CAN_ESCALATE","method_id":3},
        {"from":"EC2InstanceProfileRole","to":"EC2AdminRole"},{"from":"EC2AdminRole","to":"AdminRole"},
        {"from":"AnalyticsRole","to":"MLRole"},{"from":"MLRole","to":"IAMPowerRole"},
        {"from":"IAMPowerRole","to":"AdminRole","type":"CAN_ESCALATE","method_id":9},
        {"from":"BackendDevRole","to":"FullStackRole"},{"from":"FullStackRole","to":"LambdaBasicRole"},
        {"from":"LambdaBasicRole","to":"LambdaExecutionRole"},
        {"from":"LambdaExecutionRole","to":"LambdaDeployRole"},
        {"from":"LambdaDeployRole","to":"LambdaAdminRole","type":"CAN_ESCALATE","method_id":15},
        {"from":"LambdaAdminRole","to":"AdminRole"},
        {"from":"GlueServiceRole","to":"GlueDevRole"},{"from":"GlueDevRole","to":"GlueDeployRole"},
        {"from":"GlueDeployRole","to":"GlueAdminRole","type":"CAN_ESCALATE","method_id":19},
        {"from":"GlueAdminRole","to":"AdminRole"},
        {"from":"InternRole","to":"CFNReadRole"},{"from":"CFNReadRole","to":"CFNDeployRole"},
        {"from":"CFNDeployRole","to":"CFNDeployerRole"},
        {"from":"CFNDeployerRole","to":"CFNAdminRole","type":"CAN_ESCALATE","method_id":21},
        {"from":"CFNAdminRole","to":"AdminRole"},
        {"from":"DataPipelineRole","to":"DataPipelineAdminRole"},
        {"from":"DataPipelineAdminRole","to":"PipelineDeployRole"},
        {"from":"PipelineDeployRole","to":"InlineWriterRole"},
        {"from":"InlineWriterRole","to":"AdminRole","type":"CAN_ESCALATE","method_id":12},
        {"from":"DataScienceRole","to":"SageMakerBasicRole"},
        {"from":"SageMakerBasicRole","to":"SageMakerNotebookRole"},
        {"from":"SageMakerNotebookRole","to":"SageMakerDeployRole"},
        {"from":"SageMakerDeployRole","to":"SageMakerAdminRole","type":"CAN_ESCALATE","method_id":27},
        {"from":"SageMakerAdminRole","to":"AdminRole"},
        {"from":"DBAdmin","to":"DBAdminRole"},{"from":"DBWriteRole","to":"DBAdminRole"},
        {"from":"DBAdminRole","to":"CodeStarRole"},{"from":"CodeStarRole","to":"CodeStarDeployRole"},
        {"from":"CodeStarDeployRole","to":"CodeStarOwnerRole","type":"CAN_ESCALATE","method_id":24},
        {"from":"CodeStarOwnerRole","to":"SuperAdminRole"},{"from":"SuperAdminRole","to":"AdminRole"},
        {"from":"MLEngineerRole","to":"UserManagerRole"},
        {"from":"UserManagerRole","to":"GroupManagerRole","type":"CAN_ESCALATE","method_id":4},
        {"from":"GroupManagerRole","to":"PowerUserRole","type":"CAN_ESCALATE","method_id":8},
        {"from":"PowerUserRole","to":"AdminRole"},
        {"from":"SecurityAuditRole","to":"S3ReadRole"},{"from":"S3ReadRole","to":"S3WriteRole"},
        {"from":"S3WriteRole","to":"S3AdminRole"},
        {"from":"S3AdminRole","to":"SecretsManagerRole","type":"CAN_ESCALATE","method_id":2},
        {"from":"SecretsManagerRole","to":"CrossAccountRole"},
        {"from":"CrossAccountRole","to":"RootEquivalentRole"},{"from":"RootEquivalentRole","to":"AdminRole"},
        {"from":"FrontendDevRole","to":"LambdaS3Role"},{"from":"LambdaS3Role","to":"LambdaBasicRole"},
        {"from":"DataRole","to":"MLRole"},{"from":"MLRole","to":"MLEngineerRole"},
        {"from":"LoggingRole","to":"MonitoringRole"},{"from":"MonitoringRole","to":"ExternalAuditorRole"},
        {"from":"ExternalAuditorRole","to":"ReadOnlyRole"},{"from":"SecurityAuditRole","to":"LoggingRole"},
        {"from":"DBReadRole","to":"DBWriteRole"},{"from":"LambdaAdminRole","to":"LambdaS3Role"},
        {"from":"AdminRole","to":"customer-pii-bucket","type":"HAS_ACCESS"},
        {"from":"AdminRole","to":"admin-credentials","type":"HAS_ACCESS"},
        {"from":"AdminRole","to":"audit-table","type":"HAS_ACCESS"},
        {"from":"AdminRole","to":"admin-lambda","type":"HAS_ACCESS"},
        {"from":"AdminRole","to":"auth-lambda","type":"HAS_ACCESS"},
        {"from":"SuperAdminRole","to":"admin-credentials","type":"HAS_ACCESS"},
        {"from":"SuperAdminRole","to":"customer-pii-bucket","type":"HAS_ACCESS"},
        {"from":"RootEquivalentRole","to":"customer-pii-bucket","type":"HAS_ACCESS"},
        {"from":"RootEquivalentRole","to":"admin-credentials","type":"HAS_ACCESS"},
        {"from":"RootEquivalentRole","to":"secrets-backup-bucket","type":"HAS_ACCESS"},
        {"from":"LambdaAdminRole","to":"admin-lambda","type":"HAS_ACCESS"},
        {"from":"LambdaAdminRole","to":"data-processor-lambda","type":"HAS_ACCESS"},
        {"from":"LambdaExecutionRole","to":"report-generator-lambda","type":"HAS_ACCESS"},
        {"from":"LambdaS3Role","to":"ml-training-data","type":"HAS_ACCESS"},
        {"from":"LambdaS3Role","to":"analytics-bucket","type":"HAS_ACCESS"},
        {"from":"BackendDevRole","to":"data-processor-lambda","type":"HAS_ACCESS"},
        {"from":"BackendDevRole","to":"auth-lambda","type":"HAS_ACCESS"},
        {"from":"PipelineDeployRole","to":"report-generator-lambda","type":"HAS_ACCESS"},
        {"from":"EC2AdminRole","to":"prod-server","type":"HAS_ACCESS"},
        {"from":"EC2AdminRole","to":"bastion-host","type":"HAS_ACCESS"},
        {"from":"EC2InstanceProfileRole","to":"build-server","type":"HAS_ACCESS"},
        {"from":"GlueAdminRole","to":"etl-dev-endpoint","type":"HAS_ACCESS"},
        {"from":"GlueAdminRole","to":"data-catalog","type":"HAS_ACCESS"},
        {"from":"GlueServiceRole","to":"data-catalog","type":"HAS_ACCESS"},
        {"from":"SageMakerAdminRole","to":"ml-notebook-prod","type":"HAS_ACCESS"},
        {"from":"SageMakerAdminRole","to":"ml-notebook-dev","type":"HAS_ACCESS"},
        {"from":"SageMakerNotebookRole","to":"ml-notebook-dev","type":"HAS_ACCESS"},
        {"from":"CFNAdminRole","to":"infra-stack","type":"HAS_ACCESS"},
        {"from":"CFNDeployRole","to":"infra-stack","type":"HAS_ACCESS"},
        {"from":"DBAdminRole","to":"db-credentials","type":"HAS_ACCESS"},
        {"from":"DBAdminRole","to":"users-table","type":"HAS_ACCESS"},
        {"from":"DBAdminRole","to":"sessions-table","type":"HAS_ACCESS"},
        {"from":"DBWriteRole","to":"users-table","type":"HAS_ACCESS"},
        {"from":"DBReadRole","to":"audit-table","type":"HAS_ACCESS"},
        {"from":"DataPipelineRole","to":"users-table","type":"HAS_ACCESS"},
        {"from":"SecretsManagerRole","to":"db-credentials","type":"HAS_ACCESS"},
        {"from":"SecretsManagerRole","to":"api-keys-secret","type":"HAS_ACCESS"},
        {"from":"CrossAccountRole","to":"secrets-backup-bucket","type":"HAS_ACCESS"},
        {"from":"S3AdminRole","to":"prod-data-bucket","type":"HAS_ACCESS"},
        {"from":"S3AdminRole","to":"customer-pii-bucket","type":"HAS_ACCESS"},
        {"from":"S3AdminRole","to":"audit-logs-bucket","type":"HAS_ACCESS"},
        {"from":"S3AdminRole","to":"secrets-backup-bucket","type":"HAS_ACCESS"},
        {"from":"S3WriteRole","to":"prod-data-bucket","type":"HAS_ACCESS"},
        {"from":"S3WriteRole","to":"deployment-artifacts","type":"HAS_ACCESS"},
        {"from":"S3ReadRole","to":"backup-bucket","type":"HAS_ACCESS"},
        {"from":"S3ReadRole","to":"analytics-bucket","type":"HAS_ACCESS"},
        {"from":"DataScienceRole","to":"ml-training-data","type":"HAS_ACCESS"},
        {"from":"AnalyticsRole","to":"analytics-bucket","type":"HAS_ACCESS"},
        {"from":"LoggingRole","to":"audit-logs-bucket","type":"HAS_ACCESS"},
        {"from":"MonitoringRole","to":"audit-table","type":"HAS_ACCESS"},
    ],
}


@router.post("/scenario/demo/load", tags=["scenarios-demo"])
def load_demo_scenario():
    """Load the built-in EnterpriseAttack demo scenario into Neo4j."""
    try:
        logger = __import__("logging").getLogger(__name__)
        logger.info("Loading EnterpriseAttack demo scenario")
        result = builder.build_scenario(_ENTERPRISE_DEMO)
        return result
    except Exception as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Error loading demo scenario: {e}")
        return {"error": str(e)}, 500


@router.post("/scenario/build", tags=["scenarios"])
def build_scenario(data: ScenarioRequest):
    """Build a new attack scenario from JSON definition."""
    try:
        from app.validation import validate_scenario_request
        from app.database.neo4j_connection import Neo4jConnectionError
        from fastapi import HTTPException
        
        logger = __import__("logging").getLogger(__name__)
        
        # Validate request
        validated_data = validate_scenario_request(data.model_dump())
        logger.info(f"Building scenario: {validated_data['scenario_name']}")
        
        result = builder.build_scenario(validated_data)
        return result
        
    except __import__("app.validation", fromlist=["ValidationError"]).ValidationError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.warning(f"Validation error in build_scenario: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Neo4j error: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Error building scenario: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get("/scenario/{scenario_name}", tags=["scenarios"])
def get_scenario(scenario_name: str):
    """Get all nodes and relationships in a scenario."""
    try:
        from app.validation import validate_scenario_name
        from app.database.neo4j_connection import Neo4jConnectionError
        from fastapi import HTTPException
        
        logger = __import__("logging").getLogger(__name__)
        
        # Validate input
        scenario_name = validate_scenario_name(scenario_name)
        logger.debug(f"Getting scenario: {scenario_name}")
        
        query_nodes = """
        MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(n)
        RETURN n.name AS name, labels(n) AS labels
        """
        query_rels = """
        MATCH (s:Scenario {name:$scenario_name})-[:CONTAINS]->(a)-[r]->(b)
        RETURN a.name AS from, type(r) AS rel, b.name AS to
        """
        
        from app.database.neo4j_connection import neo4j_db
        nodes = neo4j_db.run_query(query_nodes, {"scenario_name": scenario_name})
        rels = neo4j_db.run_query(query_rels, {"scenario_name": scenario_name})
        
        logger.info(f"Retrieved scenario {scenario_name}: {len(nodes)} nodes, {len(rels)} relationships")
        return {"nodes": nodes, "relationships": rels}
        
    except __import__("app.validation", fromlist=["ValidationError"]).ValidationError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.warning(f"Validation error in get_scenario: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Neo4j error: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Error getting scenario: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


@router.delete("/scenario/{scenario_name}", tags=["scenarios"])
def delete_scenario(scenario_name: str):
    """Delete a scenario and all its nodes/relationships."""
    try:
        from app.validation import validate_scenario_name
        from app.database.neo4j_connection import Neo4jConnectionError
        from fastapi import HTTPException
        
        logger = __import__("logging").getLogger(__name__)
        
        # Validate input
        scenario_name = validate_scenario_name(scenario_name)
        logger.info(f"Deleting scenario: {scenario_name}")
        
        from app.cache import invalidate_scenario
        builder.graph.delete_scenario_and_contents(scenario_name)
        invalidate_scenario(scenario_name)
        
        logger.info(f"Scenario deleted: {scenario_name}")
        return {"status": "scenario deleted", "scenario_name": scenario_name}
        
    except __import__("app.validation", fromlist=["ValidationError"]).ValidationError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.warning(f"Validation error in delete_scenario: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Neo4jConnectionError as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Neo4j error: {e}")
        raise HTTPException(status_code=503, detail="Database connection failed")
    except Exception as e:
        logger = __import__("logging").getLogger(__name__)
        logger.error(f"Error deleting scenario: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")


