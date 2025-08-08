from crewai import Task
from textwrap import dedent
from typing import Optional, List, Any
import logging

logger = logging.getLogger(__name__)


class ReconnaissanceTasks:
    """
    Factory class for creating reconnaissance tasks
    """
    
    @staticmethod
    def create_subdomain_discovery_task(agent: Any, domain: str) -> Task:
        """
        Creates a task for comprehensive subdomain discovery
        """
        return Task(
            description=dedent(f"""
                Perform comprehensive subdomain discovery for the domain: {domain}
                
                Execute the following steps:
                1. Query Certificate Transparency logs using crt.sh
                2. Perform DNS enumeration for common record types
                3. Use subfinder tool to discover subdomains from multiple sources
                4. Validate discovered subdomains by resolving them
                5. Identify wildcard domains and CDN usage
                
                For each discovered subdomain, gather:
                - IP address(es)
                - CNAME records
                - Whether it's active/responding
                - Any associated services
                
                Compile all findings into a structured list with metadata.
            """),
            expected_output=dedent("""
                A comprehensive JSON report containing:
                - Total number of unique subdomains discovered
                - List of all subdomains with their details:
                  - Subdomain name
                  - IP addresses
                  - CNAME records
                  - Status (active/inactive)
                  - Discovery source
                - Wildcard domains identified
                - CDN services detected
                - Summary statistics
            """),
            agent=agent,
            output_file=f"results/subdomains_{domain.replace('.', '_')}.json"
        )
    
    @staticmethod
    def create_port_scanning_task(agent: Any, targets: List[str]) -> Task:
        """
        Creates a task for port scanning and service detection
        """
        targets_str = ', '.join(targets[:5]) + ('...' if len(targets) > 5 else '')
        
        return Task(
            description=dedent(f"""
                Perform port scanning and service detection on the following targets:
                {targets_str}
                
                Scanning requirements:
                1. Scan top 1000 TCP ports using naabu
                2. Perform service version detection on open ports
                3. Identify SSL/TLS services using tlsx
                4. Perform banner grabbing where possible
                5. Group results by service type
                
                For each open port discovered:
                - Port number and protocol
                - Service name and version
                - Banner information
                - SSL certificate details (if applicable)
                - Potential vulnerabilities associated with the service version
            """),
            expected_output=dedent("""
                A detailed port scan report containing:
                - Summary of total ports scanned and found open
                - Per-host results:
                  - Host IP/domain
                  - List of open ports with service details
                  - OS fingerprint (if detected)
                  - SSL/TLS information
                - Services grouped by type (web, database, mail, etc.)
                - High-risk services identified
                - Recommendations for further investigation
            """),
            agent=agent,
            context_files=["results/subdomains_*.json"]
        )
    
    @staticmethod
    def create_web_analysis_task(agent: Any, web_targets: List[str]) -> Task:
        """
        Creates a task for web application analysis
        """
        return Task(
            description=dedent(f"""
                Analyze web applications running on discovered HTTP/HTTPS services.
                
                For each web service:
                1. Use httpx to probe and gather initial information
                2. Identify the technology stack (web server, framework, CMS)
                3. Check security headers configuration
                4. Discover API endpoints and interesting paths
                5. Check for common misconfigurations
                6. Identify authentication mechanisms
                
                Analysis should include:
                - Response codes and redirects
                - Technology fingerprinting
                - Security headers assessment
                - Cookie configuration
                - CORS policy
                - Content Security Policy
                - Potential information disclosure
            """),
            expected_output=dedent("""
                Web application analysis report with:
                - List of all web services analyzed
                - Per-application details:
                  - URL and title
                  - Technology stack identified
                  - Security headers score
                  - Authentication methods
                  - API endpoints discovered
                  - Potential security issues
                - Risk categorization (High/Medium/Low)
                - Recommended security improvements
                - Priority targets for vulnerability scanning
            """),
            agent=agent,
            dependencies=["port_scanning"]
        )
    
    @staticmethod
    def create_dns_analysis_task(agent: Any, domain: str) -> Task:
        """
        Creates a task for comprehensive DNS analysis
        """
        return Task(
            description=dedent(f"""
                Perform comprehensive DNS analysis for {domain} and its subdomains.
                
                Tasks to complete:
                1. Enumerate all DNS record types (A, AAAA, MX, TXT, NS, SOA, CAA)
                2. Check for DNS zone transfer vulnerabilities
                3. Identify mail server configuration
                4. Analyze SPF, DKIM, and DMARC records
                5. Check for subdomain takeover possibilities
                6. Identify DNS security features (DNSSEC)
                
                Pay special attention to:
                - Misconfigurations that could lead to attacks
                - Exposed internal infrastructure
                - Third-party service integrations
                - Cloud service providers identified through DNS
            """),
            expected_output=dedent("""
                DNS analysis report containing:
                - Complete DNS record inventory
                - Mail server configuration and security
                - SPF/DKIM/DMARC analysis
                - Subdomain takeover vulnerabilities
                - DNS security posture assessment
                - Cloud services identified
                - Security recommendations
                - Risk assessment for DNS-based attacks
            """),
            agent=agent,
            output_file=f"results/dns_analysis_{domain.replace('.', '_')}.json"
        )
    
    @staticmethod
    def create_asset_consolidation_task(agent: Any, context_tasks: List[Task]) -> Task:
        """
        Creates a task to consolidate all discovered assets
        """
        return Task(
            description=dedent("""
                Review and consolidate all reconnaissance findings from previous tasks.
                
                Consolidation requirements:
                1. Merge all discovered assets into a unified inventory
                2. Remove duplicates and validate all entries
                3. Correlate information across different discovery methods
                4. Create a hierarchical asset map
                5. Identify relationships between assets
                6. Prioritize assets for vulnerability scanning
                
                The consolidated inventory should be:
                - Complete and deduplicated
                - Properly categorized by asset type
                - Enriched with all available metadata
                - Ready for vulnerability scanning phase
            """),
            expected_output=dedent("""
                A comprehensive JSON asset inventory containing:
                {
                    "summary": {
                        "total_domains": <number>,
                        "total_subdomains": <number>,
                        "total_ips": <number>,
                        "total_web_apps": <number>,
                        "total_services": <number>
                    },
                    "assets": [
                        {
                            "type": "domain|subdomain|ip|service",
                            "identifier": "<asset_id>",
                            "details": {},
                            "metadata": {},
                            "risk_score": <1-10>,
                            "scan_priority": "high|medium|low"
                        }
                    ],
                    "relationships": [],
                    "recommendations": []
                }
            """),
            agent=agent,
            context=context_tasks,
            output_file="results/consolidated_assets.json"
        )
