"""
GraphQL Security Analyzer Module

Detects GraphQL vulnerabilities including:
- Introspection query exposure
- Schema extraction
- Query complexity attacks
- Directive enumeration
- Batch query attacks
- Field suggestions leak
"""
import json
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

from ..models.findings import FindingData
from ..models.schemas import Severity, VulnerabilityModule
from ..utils.http_client import http_client
from ..utils.logger import get_logger

logger = get_logger("graphql_analyzer")


class GraphQLAnalyzer:
    """GraphQL security analyzer"""
    
    # Common GraphQL endpoints
    GRAPHQL_PATHS = [
        "/graphql", "/api/graphql", "/api/v1/graphql", "/graphiql",
        "/graphql/console", "/graphql.php", "/graphql/api", "/query"
    ]
    
    # Introspection query
    INTROSPECTION_QUERY = """
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types {
          ...FullType
        }
        directives {
          name
          description
          locations
          args {
            ...InputValue
          }
        }
      }
    }
    fragment FullType on __Type {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          ...InputValue
        }
        type {
          ...TypeRef
        }
        isDeprecated
        deprecationReason
      }
      inputFields {
        ...InputValue
      }
      interfaces {
        ...TypeRef
      }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
      }
      possibleTypes {
        ...TypeRef
      }
    }
    fragment InputValue on __InputValue {
      name
      description
      type {
        ...TypeRef
      }
      defaultValue
    }
    fragment TypeRef on __Type {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                  ofType {
                    kind
                    name
                  }
                }
              }
            }
          }
        }
      }
    }
    """
    
    # Simplified introspection
    SIMPLE_INTROSPECTION = """
    {
      __schema {
        queryType { name }
        mutationType { name }
        types {
          name
          kind
        }
      }
    }
    """
    
    # Query for field suggestions
    FIELD_SUGGESTION_QUERY = """
    query {
      __schema {
        queryType {
          fields {
            name
          }
        }
      }
    }
    """
    
    def __init__(self):
        self.graphql_regex = re.compile(r'/graphql|/api/query', re.IGNORECASE)
    
    async def analyze(self, target_url: str, html_content: str) -> List[FindingData]:
        """
        Analyze GraphQL endpoints for vulnerabilities
        
        Args:
            target_url: Target URL to analyze
            html_content: HTML content from the target
            
        Returns:
            List of findings
        """
        findings = []
        
        # Find GraphQL endpoints
        endpoints = await self._discover_endpoints(target_url, html_content)
        
        if not endpoints:
            logger.info(f"No GraphQL endpoints found at {target_url}")
            return findings
        
        logger.info(f"Found {len(endpoints)} GraphQL endpoint(s)")
        
        for endpoint in endpoints:
            # Analyze each endpoint
            endpoint_findings = await self._analyze_endpoint(endpoint)
            findings.extend(endpoint_findings)
        
        return findings
    
    async def _discover_endpoints(self, base_url: str, html_content: str) -> List[str]:
        """Discover GraphQL endpoints"""
        endpoints = set()
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        # Check common paths
        for path in self.GRAPHQL_PATHS:
            url = f"{base}{path}"
            try:
                # Check if GraphQL endpoint exists
                response = await http_client.options(url)
                if response.status_code < 500:
                    endpoints.add(url)
            except Exception:
                pass
        
        # Check HTML for GraphQL references
        graphql_refs = re.findall(
            r'(?:href|src|action)=["\']([^"\']*(?:graphql|graphiql)[^"\']*)["\']',
            html_content,
            re.IGNORECASE
        )
        
        for ref in graphql_refs:
            if ref.startswith("http"):
                endpoints.add(ref)
            else:
                endpoints.add(f"{base}{ref}")
        
        # Also check the base URL itself for GraphQL
        endpoints.add(base_url)
        
        return list(endpoints)
    
    async def _analyze_endpoint(self, endpoint: str) -> List[FindingData]:
        """Analyze a single GraphQL endpoint"""
        findings = []
        
        # Test introspection
        introspect_findings = await self._test_introspection(endpoint)
        findings.extend(introspect_findings)
        
        # Test field suggestions
        suggestion_findings = await self._test_field_suggestions(endpoint)
        findings.extend(suggestion_findings)
        
        # Test batch queries
        batch_findings = await self._test_batch_queries(endpoint)
        findings.extend(batch_findings)
        
        # Test query complexity
        complexity_findings = await self._test_query_complexity(endpoint)
        findings.extend(complexity_findings)
        
        # Test directives
        directive_findings = await self._test_directives(endpoint)
        findings.extend(directive_findings)
        
        return findings
    
    async def _test_introspection(self, endpoint: str) -> List[FindingData]:
        """Test if introspection is enabled"""
        findings = []
        
        try:
            # Try POST request with introspection query
            response = await http_client.post(
                endpoint,
                json={"query": self.INTROSPECTION_QUERY}
            )
            
            if response.status_code == 200:
                try:
                    data = json.loads(response.text)
                    
                    # Check if introspection worked
                    if "data" in data and data["data"]:
                        schema = data["data"].get("__schema", {})
                        
                        if schema:
                            # Introspection is enabled
                            finding = FindingData(
                                title="GraphQL Introspection Enabled",
                                description=(
                                    "GraphQL introspection query is enabled, allowing anyone to "
                                    "discover the full schema including types, queries, mutations, "
                                    "and fields. This information can aid attackers in understanding "
                                    "the API structure and finding additional vulnerabilities."
                                ),
                                severity=Severity.INFO,
                                module=VulnerabilityModule.GRAPHQL,
                                affected_url=endpoint,
                                evidence={
                                    "introspection_enabled": True,
                                    "query_type": schema.get("queryType", {}).get("name"),
                                    "mutation_type": schema.get("mutationType", {}).get("name"),
                                    "types_count": len(schema.get("types", []))
                                },
                                remediation=(
                                    "1. Disable introspection in production if not needed\n"
                                    "2. Use @isAuthenticated directive on schema\n"
                                    "3. Implement rate limiting on introspection queries\n"
                                    "4. Consider allowing introspection only from admin IPs"
                                ),
                                references=[
                                    "https://graphql.org/learn/introspection/",
                                    "https://owasp.org/www-project-web-security-testing-guide/"
                                ],
                                cwe_id="CWE-200"
                            )
                            findings.append(finding)
                            
                            # Extract and analyze the schema
                            type_findings = await self._analyze_schema_types(endpoint, schema)
                            findings.extend(type_findings)
                            
                except json.JSONDecodeError:
                    logger.debug(f"Invalid JSON response from {endpoint}")
                    
        except Exception as e:
            logger.debug(f"Error testing introspection: {e}")
        
        return findings
    
    async def _analyze_schema_types(self, endpoint: str, schema: Dict) -> List[FindingData]:
        """Analyze schema types for sensitive information"""
        findings = []
        
        sensitive_types = ["user", "admin", "password", "secret", "token", "auth", "credential"]
        
        types = schema.get("types", [])
        
        for type_info in types:
            type_name = type_info.get("name", "")
            
            # Skip internal types
            if type_name.startswith("__"):
                continue
            
            # Check for sensitive type names
            if any(sens in type_name.lower() for sens in sensitive_types):
                finding = FindingData(
                    title="GraphQL Sensitive Type Exposure",
                    description=(
                        f"The GraphQL schema exposes a potentially sensitive type: '{type_name}'. "
                        "This could reveal internal data structures or sensitive operations."
                    ),
                    severity=Severity.MEDIUM,
                    module=VulnerabilityModule.GRAPHQL,
                    affected_url=endpoint,
                    evidence={
                        "sensitive_type": type_name,
                        "kind": type_info.get("kind")
                    },
                    remediation=(
                        "1. Review type names in schema\n"
                        "2. Use descriptive but non-revealing names\n"
                        "3. Consider hiding internal types\n"
                        "4. Implement proper authorization"
                    ),
                    references=["https://graphql.org/learn/schema/"]
                )
                findings.append(finding)
        
        return findings
    
    async def _test_field_suggestions(self, endpoint: str) -> List[FindingData]:
        """Test for field suggestion information leakage"""
        findings = []
        
        try:
            # Send query with typo to trigger suggestions
            test_query = """
            query {
              uers {  # Typo - should trigger suggestion
                id
              }
            }
            """
            
            response = await http_client.post(
                endpoint,
                json={"query": test_query}
            )
            
            if response.status_code == 200:
                response_lower = response.text.lower()
                
                # Check for field suggestions in error
                if "did you mean" in response_lower or "uers" in response_lower:
                    finding = FindingData(
                        title="GraphQL Field Suggestions Leak",
                        description=(
                            "GraphQL field suggestions are enabled, which can leak information "
                            "about available fields and types through error messages. Attackers "
                            "can use this to discover the schema even without introspection."
                        ),
                        severity=Severity.LOW,
                        module=VulnerabilityModule.GRAPHQL,
                        affected_url=endpoint,
                        evidence={
                            "suggestions_enabled": True,
                            "sample_error": "Contains field suggestions"
                        },
                        remediation=(
                            "1. Disable field suggestions in production\n"
                            "2. Customize error messages\n"
                            "3. Use custom validation"
                        ),
                        references=["https://github.com/dgraph-io/graphql/blob/master/schema/schema.md"]
                    )
                    findings.append(finding)
                    
        except Exception as e:
            logger.debug(f"Error testing field suggestions: {e}")
        
        return findings
    
    async def _test_batch_queries(self, endpoint: str) -> List[FindingData]:
        """Test for batch query attacks"""
        findings = []
        
        try:
            # Send multiple queries in one request
            batch_query = [
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
                {"query": "{ __typename }"},
            ]
            
            response = await http_client.post(
                endpoint,
                json=batch_query  # Array instead of object
            )
            
            if response.status_code == 200:
                try:
                    data = json.loads(response.text)
                    
                    # Check if batch queries are accepted
                    if isinstance(data, list) and len(data) == len(batch_query):
                        finding = FindingData(
                            title="GraphQL Batch Query Attack Possible",
                            description=(
                                "The GraphQL endpoint accepts batch queries, which can be exploited "
                                "to bypass rate limits and perform mass enumeration. Attackers can "
                                "send multiple queries in a single request."
                            ),
                            severity=Severity.MEDIUM,
                            module=VulnerabilityModule.GRAPHQL,
                            affected_url=endpoint,
                            evidence={
                                "batch_queries_supported": True,
                                "max_batch_size": len(data)
                            },
                            remediation=(
                                "1. Disable batch queries if not needed\n"
                                "2. Implement per-query rate limiting\n"
                                "3. Use query cost analysis\n"
                                "4. Set maximum batch size limits"
                            ),
                            references=[
                                "https://lab.wallarm.com/graphql-batching-attack/",
                                "https://portswigger.net/web-security/graphql"
                            ],
                            cwe_id="CWE-770"
                        )
                        findings.append(finding)
                        
                except json.JSONDecodeError:
                    pass
                    
        except Exception as e:
            logger.debug(f"Error testing batch queries: {e}")
        
        return findings
    
    async def _test_query_complexity(self, endpoint: str) -> List[FindingData]:
        """Test for query complexity analysis"""
        findings = []
        
        try:
            # Send deeply nested query
            complex_query = """
            query {
              users {
                posts {
                  comments {
                    author {
                      posts {
                        comments {
                          author {
                            posts {
                              title
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
            """
            
            response = await http_client.post(
                endpoint,
                json={"query": complex_query}
            )
            
            # If query succeeds without complexity analysis
            if response.status_code == 200 and "errors" not in response.text.lower():
                finding = FindingData(
                    title="GraphQL Missing Query Complexity Analysis",
                    description=(
                        "The GraphQL endpoint does not appear to analyze query complexity. "
                        "This can lead to Denial of Service attacks through deeply nested "
                        "or expensive queries that consume excessive server resources."
                    ),
                    severity=Severity.HIGH,
                    module=VulnerabilityModule.GRAPHQL,
                    affected_url=endpoint,
                    evidence={
                        "complexity_analysis": "not_detected",
                        "query_depth": "unlimited"
                    },
                    remediation=(
                        "1. Implement query complexity analysis\n"
                        "2. Set maximum depth limits\n"
                        "3. Use cost limits per query\n"
                        "4. Implement query timeouts\n"
                        "5. Add pagination requirements"
                    ),
                    references=[
                        "https://graphql.org/learn/queries/",
                        "https://github.com/4Catalyzer/graphql-validation-complexity"
                    ],
                    cwe_id="CWE-400"
                )
                findings.append(finding)
                
        except Exception as e:
            logger.debug(f"Error testing query complexity: {e}")
        
        return findings
    
    async def _test_directives(self, endpoint: str) -> List[FindingData]:
        """Test for directive exposure"""
        findings = []
        
        try:
            # Query for directives
            directive_query = """
            {
              __schema {
                directives {
                  name
                  locations
                  args {
                    name
                  }
                }
              }
            }
            """
            
            response = await http_client.post(
                endpoint,
                json={"query": directive_query}
            )
            
            if response.status_code == 200:
                try:
                    data = json.loads(response.text)
                    
                    if "data" in data and data["data"]:
                        directives = data["data"].get("__schema", {}).get("directives", [])
                        
                        if directives:
                            # Check for dangerous directives
                            dangerous = ["skip", "include", "deprecated"]
                            
                            for directive in directives:
                                if directive.get("name") in dangerous:
                                    finding = FindingData(
                                        title="GraphQL Sensitive Directives Exposed",
                                        description=(
                                            f"The schema exposes the '@{directive.get('name')}' directive. "
                                            "These directives can be used to bypass field-level security "
                                            "or access deprecated fields."
                                        ),
                                        severity=Severity.LOW,
                                        module=VulnerabilityModule.GRAPHQL,
                                        affected_url=endpoint,
                                        evidence={
                                            "directive": directive.get("name"),
                                            "locations": directive.get("locations")
                                        },
                                        remediation=(
                                            "1. Review directive usage\n"
                                            "2. Implement directive authorization\n"
                                            "3. Disable @skip and @include if not needed\n"
                                            "4. Remove deprecated fields"
                                        ),
                                        references=["https://graphql.org/learn/queries/"]
                                    )
                                    findings.append(finding)
                                    
                except json.JSONDecodeError:
                    pass
                    
        except Exception as e:
            logger.debug(f"Error testing directives: {e}")
        
        return findings


graphql_analyzer = GraphQLAnalyzer()

