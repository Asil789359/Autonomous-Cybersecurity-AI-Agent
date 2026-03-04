"""
Vector Database Service using ChromaDB

Stores vulnerability patterns and knowledge for the AI agent
"""
from typing import List, Dict, Any, Optional
import chromadb
from chromadb.config import Settings as ChromaSettings

from ..config import get_settings
from ..utils.logger import get_logger

logger = get_logger("vector_db")


class VectorDBService:
    """Vector database for vulnerability knowledge"""
    
    def __init__(self):
        self.settings = get_settings()
        self._client: Optional[chromadb.PersistentClient] = None
        self._initialized = False
    
    def initialize(self):
        """Initialize the vector database"""
        try:
            self._client = chromadb.PersistentClient(
                path=str(self.settings.data_dir / "chroma_db"),
                settings=ChromaSettings(
                    anonymized_telemetry=False,
                    allow_reset=True
                )
            )
            
            # Create collections
            self._get_or_create_collection("vulnerabilities")
            self._get_or_create_collection("cve_data")
            self._get_or_create_collection("best_practices")
            
            self._initialized = True
            logger.info("Vector database initialized")
            
        except Exception as e:
            logger.error(f"Failed to initialize vector DB: {e}")
            self._initialized = False
    
    def _get_or_create_collection(self, name: str):
        """Get or create a collection"""
        if self._client:
            return self._client.get_or_create_collection(name)
        return None
    
    def add_vulnerability_pattern(
        self,
        vulnerability_type: str,
        description: str,
        severity: str,
        indicators: List[str],
        remediation: str
    ):
        """Add a vulnerability pattern to the knowledge base"""
        if not self._initialized:
            self.initialize()
        
        collection = self._get_or_create_collection("vulnerabilities")
        
        if collection:
            try:
                collection.add(
                    documents=[description],
                    metadatas=[{
                        "type": vulnerability_type,
                        "severity": severity,
                        "remediation": remediation
                    }],
                    ids=[vulnerability_type]
                )
                logger.info(f"Added vulnerability pattern: {vulnerability_type}")
            except Exception as e:
                logger.error(f"Error adding vulnerability pattern: {e}")
    
    def search_vulnerabilities(
        self,
        query: str,
        n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """Search for similar vulnerability patterns"""
        if not self._initialized:
            self.initialize()
        
        collection = self._get_or_create_collection("vulnerabilities")
        
        if collection:
            try:
                results = collection.query(
                    query_texts=[query],
                    n_results=n_results
                )
                
                vulnerabilities = []
                if results and results.get("documents"):
                    for i, doc in enumerate(results["documents"][0]):
                        vulnerabilities.append({
                            "description": doc,
                            "type": results["metadatas"][0][i].get("type"),
                            "severity": results["metadatas"][0][i].get("severity"),
                            "remediation": results["metadatas"][0][i].get("remediation")
                        })
                
                return vulnerabilities
                
            except Exception as e:
                logger.error(f"Error searching vulnerabilities: {e}")
        
        return []
    
    def add_cve_data(
        self,
        cve_id: str,
        description: str,
        severity: str,
        cvss_score: float,
        references: List[str]
    ):
        """Add CVE data to the knowledge base"""
        if not self._initialized:
            self.initialize()
        
        collection = self._get_or_create_collection("cve_data")
        
        if collection:
            try:
                collection.add(
                    documents=[description],
                    metadatas=[{
                        "cve_id": cve_id,
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "references": ",".join(references)
                    }],
                    ids=[cve_id]
                )
            except Exception as e:
                logger.error(f"Error adding CVE data: {e}")
    
    def search_cve(
        self,
        query: str,
        n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """Search for CVE data"""
        if not self._initialized:
            self.initialize()
        
        collection = self._get_or_create_collection("cve_data")
        
        if collection:
            try:
                results = collection.query(
                    query_texts=[query],
                    n_results=n_results
                )
                
                cves = []
                if results and results.get("documents"):
                    for i, doc in enumerate(results["documents"][0]):
                        cves.append({
                            "description": doc,
                            "cve_id": results["metadatas"][0][i].get("cve_id"),
                            "severity": results["metadatas"][0][i].get("severity"),
                            "cvss_score": results["metadatas"][0][i].get("cvss_score"),
                            "references": results["metadatas"][0][i].get("references", "").split(",")
                        })
                
                return cves
                
            except Exception as e:
                logger.error(f"Error searching CVE: {e}")
        
        return []
    
    def reset(self):
        """Reset the database"""
        if self._client:
            try:
                self._client.reset()
                logger.info("Vector database reset")
            except Exception as e:
                logger.error(f"Error resetting vector DB: {e}")


vector_db = VectorDBService()

