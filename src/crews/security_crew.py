import os
import logging
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime

from crewai import Crew, Process

from ..agents import ReconnaissanceAgents, VulnerabilityAgents
from ..tasks import ReconnaissanceTasks, AnalysisTasks
from ..tools.security_tools import get_custom_security_tools
from ..tools.mcp_client import get_mcp_tools, test_mcp_connectivity
from ..config.settings import EXTERNAL_ATTACKER_PATH, NUCLEI_MCP_PATH, RESULTS_DIR, MCP_SERVERS

logger = logging.getLogger(__name__)


class SecurityCrew:
    """
    Main orchestration class for security reconnaissance and vulnerability assessment
    """
    
    def __init__(self, 
                 domain: str,
                 scan_type: str = "full",
                 priority: str = "high",
                 enable_mcp: bool = True):
        """
        Initialize the security crew
        
        Args:
            domain: Target domain for scanning
            scan_type: Type of scan (quick, standard, full, deep)
            priority: Priority level for vulnerability scanning (low, medium, high, critical)
            enable_mcp: Whether to enable MCP server integration
        """
        self.domain = domain
        self.scan_type = scan_type
        self.priority = priority
        self.enable_mcp = enable_mcp
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.results_dir = RESULTS_DIR / f"{domain.replace('.', '_')}_{self.timestamp}"
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize tool collections
        self.recon_tools = []
        self.analysis_tools = []
        
        logger.info(f"Initialized SecurityCrew for {domain} - Type: {scan_type}, Priority: {priority}")
    
    def _setup_mcp_servers(self):
        """
        Set up MCP server connections using HTTP endpoints
        """
        if not self.enable_mcp:
            logger.info("MCP servers disabled, using only custom tools")
            return
        
        try:
            # Test connectivity to MCP servers
            connectivity_results = test_mcp_connectivity()
            
            for server_name, result in connectivity_results.items():
                if result.get("status") == "connected":
                    logger.info(f"✓ MCP server '{server_name}' is connected at {result.get('url')}")
                elif result.get("status") == "disabled":
                    logger.info(f"⚠ MCP server '{server_name}' is disabled")
                else:
                    logger.warning(f"✗ MCP server '{server_name}' is not available: {result.get('error', 'Unknown error')}")
            
            # Check if any servers are connected
            connected_servers = [name for name, result in connectivity_results.items() 
                               if result.get("status") == "connected"]
            
            if not connected_servers:
                logger.warning("No MCP servers are available, falling back to custom tools only")
                self.enable_mcp = False
            else:
                logger.info(f"Using MCP servers: {', '.join(connected_servers)}")
                
        except Exception as e:
            logger.error(f"Error testing MCP server connectivity: {e}")
            self.enable_mcp = False
    
    def _setup_tools(self):
        """
        Set up all tools for agents
        """
        # Add custom security tools
        custom_tools = get_custom_security_tools()
        self.recon_tools.extend(custom_tools)
        logger.info(f"Added {len(custom_tools)} custom security tools")
        
        # Add MCP tools if available
        if self.enable_mcp:
            try:
                mcp_tools = get_mcp_tools()
                self.analysis_tools.extend(mcp_tools)
                logger.info(f"Added {len(mcp_tools)} MCP tools")
            except Exception as e:
                logger.error(f"Error adding MCP tools: {e}")
                self.enable_mcp = False
        
        # Ensure analysis tools have at least custom tools if MCP fails
        if not self.analysis_tools:
            self.analysis_tools = custom_tools.copy()
            logger.info("Using custom tools for analysis (MCP tools not available)")
        
        logger.info(f"Total tools available - Recon: {len(self.recon_tools)}, Analysis: {len(self.analysis_tools)}")
    
    def _create_agents(self) -> Dict[str, Any]:
        """
        Create all agents based on scan type
        """
        agents = {}
        
        # Always create core agents
        agents['subdomain'] = ReconnaissanceAgents.create_subdomain_agent(self.recon_tools)
        agents['web_analyzer'] = ReconnaissanceAgents.create_web_analyzer_agent(self.recon_tools)
        agents['vulnerability_scanner'] = VulnerabilityAgents.create_vulnerability_scanner_agent(self.analysis_tools)
        agents['security_analyzer'] = VulnerabilityAgents.create_security_analyzer_agent(self.analysis_tools)
        
        # Add additional agents based on scan type
        if self.scan_type in ['standard', 'full', 'deep']:
            agents['port_scanner'] = ReconnaissanceAgents.create_port_scanner_agent(self.recon_tools)
            agents['osint'] = ReconnaissanceAgents.create_osint_agent(self.recon_tools)
        
        if self.scan_type in ['full', 'deep']:
            agents['exploit_researcher'] = VulnerabilityAgents.create_exploit_researcher_agent(self.analysis_tools)
            agents['compliance_auditor'] = VulnerabilityAgents.create_compliance_auditor_agent(self.analysis_tools)
        
        logger.info(f"Created {len(agents)} agents for {self.scan_type} scan")
        return agents
    
    def _create_tasks(self, agents: Dict[str, Any]) -> List[Any]:
        """
        Create tasks based on scan type and available agents
        """
        tasks = []
        
        # Core reconnaissance tasks
        subdomain_task = ReconnaissanceTasks.create_subdomain_discovery_task(
            agents['subdomain'], self.domain
        )
        tasks.append(subdomain_task)
        
        # DNS analysis task
        dns_task = ReconnaissanceTasks.create_dns_analysis_task(
            agents['subdomain'], self.domain
        )
        tasks.append(dns_task)
        
        # Port scanning (if agent available)
        if 'port_scanner' in agents:
            port_task = ReconnaissanceTasks.create_port_scanning_task(
                agents['port_scanner'], [self.domain]
            )
            tasks.append(port_task)
        
        # Web analysis
        web_task = ReconnaissanceTasks.create_web_analysis_task(
            agents['web_analyzer'], [f"https://{self.domain}"]
        )
        tasks.append(web_task)
        
        # Asset consolidation
        consolidation_task = ReconnaissanceTasks.create_asset_consolidation_task(
            agents['subdomain'], tasks.copy()
        )
        tasks.append(consolidation_task)
        
        # Technology detection
        tech_task = AnalysisTasks.create_technology_detection_task(
            agents['vulnerability_scanner'],
            str(self.results_dir / "consolidated_assets.json")
        )
        tasks.append(tech_task)
        
        # Vulnerability scanning
        vuln_task = AnalysisTasks.create_vulnerability_scanning_task(
            agents['vulnerability_scanner'], self.priority
        )
        tasks.append(vuln_task)
        
        # Additional tasks for comprehensive scans
        if self.scan_type in ['full', 'deep'] and 'exploit_researcher' in agents:
            exploit_task = AnalysisTasks.create_exploit_research_task(
                agents['exploit_researcher'], []
            )
            tasks.append(exploit_task)
        
        # Risk assessment
        risk_task = AnalysisTasks.create_risk_assessment_task(
            agents['security_analyzer'], tasks.copy()
        )
        tasks.append(risk_task)
        
        # Final report
        final_task = AnalysisTasks.create_final_report_task(
            agents['security_analyzer'], tasks.copy()
        )
        tasks.append(final_task)
        
        logger.info(f"Created {len(tasks)} tasks for execution")
        return tasks
    
    def run(self) -> Dict[str, Any]:
        """
        Execute the security crew workflow
        """
        try:
            # Setup phase
            logger.info(f"Starting security scan for {self.domain}")
            self._setup_mcp_servers()
            self._setup_tools()
            
            # Create agents and tasks
            agents = self._create_agents()
            tasks = self._create_tasks(agents)
            
            # Create and configure crew
            crew = Crew(
                agents=list(agents.values()),
                tasks=tasks,
                process=Process.sequential,
                verbose=True,
                output_log_file=str(self.results_dir / "crew_execution.log"),
                max_rpm=10,  # Rate limiting
                share_crew=False
            )
            
            # Execute crew
            logger.info("Starting crew execution...")
            result = crew.kickoff()
            
            # Process results
            final_result = {
                "status": "success",
                "domain": self.domain,
                "scan_type": self.scan_type,
                "timestamp": self.timestamp,
                "results_directory": str(self.results_dir),
                "summary": str(result),
                "tasks_completed": len(tasks)
            }
            
            # Save summary
            self._save_summary(final_result)
            
            return final_result
            
        except Exception as e:
            logger.error(f"Error during crew execution: {e}")
            return {
                "status": "error",
                "domain": self.domain,
                "error": str(e),
                "timestamp": self.timestamp
            }
        finally:
            self._cleanup()
    
    def _save_summary(self, result: Dict[str, Any]):
        """
        Save execution summary
        """
        import json
        
        summary_file = self.results_dir / "execution_summary.json"
        with open(summary_file, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        
        logger.info(f"Saved execution summary to {summary_file}")
    
    def _cleanup(self):
        """
        Clean up resources
        """
        try:
            # No specific cleanup needed for HTTP-based MCP connections
            logger.info("Cleanup completed")
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")


class SecurityCrewBuilder:
    """
    Builder class for creating customized security crews
    """
    
    @staticmethod
    def create_quick_scan_crew(domain: str) -> SecurityCrew:
        """Create a crew for quick reconnaissance"""
        return SecurityCrew(domain, scan_type="quick", priority="high", enable_mcp=False)
    
    @staticmethod
    def create_standard_scan_crew(domain: str) -> SecurityCrew:
        """Create a crew for standard security assessment"""
        return SecurityCrew(domain, scan_type="standard", priority="high", enable_mcp=True)
    
    @staticmethod
    def create_deep_scan_crew(domain: str) -> SecurityCrew:
        """Create a crew for comprehensive security assessment"""
        return SecurityCrew(domain, scan_type="deep", priority="critical", enable_mcp=True)
    
    @staticmethod
    def create_compliance_crew(domain: str) -> SecurityCrew:
        """Create a crew focused on compliance checking"""
        crew = SecurityCrew(domain, scan_type="full", priority="medium", enable_mcp=True)
        # Additional compliance-specific configuration could go here
        return crew
