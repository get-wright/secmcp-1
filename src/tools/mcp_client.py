import asyncio
import aiohttp
import json
import logging
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from crewai.tools import BaseTool

from ..config.settings import MCP_SERVERS

logger = logging.getLogger(__name__)


class MCPRequest(BaseModel):
    """Base model for MCP requests"""
    method: str = Field(..., description="MCP method to call")
    params: Dict[str, Any] = Field(default_factory=dict, description="Parameters for the method")
    server: str = Field(default="external_attacker", description="MCP server to use (external_attacker or nuclei)")


class ExternalAttackerInput(BaseModel):
    """Input for ExternalAttacker MCP calls"""
    target: str = Field(..., description="Target domain or IP address")
    scan_type: str = Field(default="subdomain", description="Type of scan: subdomain, port, vuln, etc.")
    options: Dict[str, Any] = Field(default_factory=dict, description="Additional options for the scan")


class NucleiScanInput(BaseModel):
    """Input for Nuclei MCP calls"""
    target: str = Field(..., description="Target URL or IP address to scan")
    templates: List[str] = Field(default=[], description="Specific templates to use (empty for default)")
    severity: List[str] = Field(default=["critical", "high"], description="Severity levels to include")
    tags: List[str] = Field(default=[], description="Template tags to include")


class MCPClientTool(BaseTool):
    """
    Generic MCP client tool for communicating with both ExternalAttacker and Nuclei MCP servers
    """
    name: str = "MCP Client"
    description: str = "Communicates with MCP servers (ExternalAttacker and Nuclei) to perform security scans"
    args_schema: type = MCPRequest

    async def _make_mcp_request(self, server_config: Dict[str, Any], method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Make an async request to an MCP server"""
        url = server_config["url"]
        timeout = server_config.get("timeout", 30)
        
        request_data = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
                async with session.post(url, json=request_data) as response:
                    if response.status == 200:
                        result = await response.json()
                        return result
                    else:
                        return {
                            "error": f"HTTP {response.status}: {await response.text()}"
                        }
        except asyncio.TimeoutError:
            return {"error": f"Request timed out after {timeout} seconds"}
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}

    def _run(self, method: str, params: Dict[str, Any], server: str = "external_attacker") -> Dict[str, Any]:
        """Execute MCP request synchronously"""
        if server not in MCP_SERVERS:
            return {"error": f"Unknown MCP server: {server}"}
        
        server_config = MCP_SERVERS[server]
        if not server_config.get("enabled", True):
            return {"error": f"MCP server '{server}' is disabled"}
        
        try:
            # Run async request in sync context
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                result = loop.run_until_complete(
                    self._make_mcp_request(server_config, method, params)
                )
                return result
            finally:
                loop.close()
        except Exception as e:
            logger.error(f"Error calling MCP server {server}: {e}")
            return {"error": str(e)}


class ExternalAttackerTool(BaseTool):
    """
    Specialized tool for ExternalAttacker MCP server
    """
    name: str = "External Attacker"
    description: str = "Performs external attack simulations using ExternalAttacker MCP server"
    args_schema: type = ExternalAttackerInput

    def _run(self, target: str, scan_type: str = "subdomain", options: Dict[str, Any] = None) -> Dict[str, Any]:
        """Execute external attack scan"""
        if options is None:
            options = {}
        
        mcp_client = MCPClientTool()
        
        # Map scan types to MCP methods
        method_mapping = {
            "subdomain": "enumerate_subdomains",
            "port": "port_scan",
            "vuln": "vulnerability_scan",
            "reconnaissance": "full_recon",
            "dns": "dns_enumeration",
            "web": "web_discovery"
        }
        
        method = method_mapping.get(scan_type, "enumerate_subdomains")
        
        params = {
            "target": target,
            **options
        }
        
        logger.info(f"Calling ExternalAttacker MCP: {method} on {target}")
        result = mcp_client._run(method=method, params=params, server="external_attacker")
        
        return {
            "tool": "ExternalAttacker",
            "scan_type": scan_type,
            "target": target,
            "result": result
        }


class NucleiScanTool(BaseTool):
    """
    Specialized tool for Nuclei MCP server
    """
    name: str = "Nuclei Scanner"
    description: str = "Performs vulnerability scanning using Nuclei MCP server"
    args_schema: type = NucleiScanInput

    def _run(self, target: str, templates: List[str] = None, severity: List[str] = None, tags: List[str] = None) -> Dict[str, Any]:
        """Execute Nuclei vulnerability scan"""
        if templates is None:
            templates = []
        if severity is None:
            severity = ["critical", "high"]
        if tags is None:
            tags = []
        
        mcp_client = MCPClientTool()
        
        params = {
            "target": target,
            "templates": templates,
            "severity": severity,
            "tags": tags
        }
        
        logger.info(f"Calling Nuclei MCP: scanning {target} with severity {severity}")
        result = mcp_client._run(method="scan", params=params, server="nuclei")
        
        return {
            "tool": "Nuclei",
            "target": target,
            "templates_used": templates if templates else "default",
            "severity_filter": severity,
            "tags_filter": tags,
            "result": result
        }


# Utility functions for easy access
def get_mcp_tools() -> List[BaseTool]:
    """Get all MCP-based tools"""
    return [
        MCPClientTool(),
        ExternalAttackerTool(),
        NucleiScanTool()
    ]


def test_mcp_connectivity() -> Dict[str, Any]:
    """Test connectivity to all configured MCP servers"""
    results = {}
    
    for server_name, config in MCP_SERVERS.items():
        if not config.get("enabled", True):
            results[server_name] = {"status": "disabled"}
            continue
        
        try:
            import requests
            response = requests.get(f"{config['url']}/health", timeout=5)
            if response.status_code == 200:
                results[server_name] = {"status": "connected", "url": config["url"]}
            else:
                results[server_name] = {"status": "error", "code": response.status_code}
        except Exception as e:
            results[server_name] = {"status": "unreachable", "error": str(e)}
    
    return results


# Example usage patterns for agents
class MCPToolExamples:
    """
    Example patterns for using MCP tools in agents
    """
    
    @staticmethod
    def subdomain_enumeration_example(domain: str) -> str:
        """Example of subdomain enumeration using ExternalAttacker"""
        return f"""
        # Use ExternalAttacker for subdomain enumeration
        external_attacker = ExternalAttackerTool()
        result = external_attacker._run(
            target="{domain}",
            scan_type="subdomain",
            options={{
                "wordlist": "common",
                "recursive": True,
                "timeout": 300
            }}
        )
        """
    
    @staticmethod
    def vulnerability_scan_example(target: str) -> str:
        """Example of vulnerability scanning using Nuclei"""
        return f"""
        # Use Nuclei for vulnerability scanning
        nuclei = NucleiScanTool()
        result = nuclei._run(
            target="{target}",
            severity=["critical", "high", "medium"],
            tags=["cve", "exposure", "misconfig"]
        )
        """
    
    @staticmethod
    def combined_scan_example(domain: str) -> str:
        """Example of combined reconnaissance and vulnerability scanning"""
        return f"""
        # Step 1: Enumerate subdomains
        external_attacker = ExternalAttackerTool()
        subdomains = external_attacker._run(
            target="{domain}",
            scan_type="subdomain"
        )
        
        # Step 2: Scan discovered assets for vulnerabilities
        nuclei = NucleiScanTool()
        for subdomain in subdomains.get('result', {{}}).get('subdomains', []):
            vuln_results = nuclei._run(
                target=subdomain,
                severity=["critical", "high"]
            )
        """
