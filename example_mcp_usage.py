#!/usr/bin/env python3
"""
Example usage of CrewAI with MCP integration
This script demonstrates how to use the ExternalAttacker and Nuclei MCP servers
"""

import sys
import os
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from src.tools.mcp_client import ExternalAttackerTool, NucleiScanTool, test_mcp_connectivity
from src.crews.security_crew import SecurityCrewBuilder


def example_mcp_direct_usage():
    """
    Example of using MCP tools directly
    """
    print("🔧 Direct MCP Tool Usage Example")
    print("=" * 40)
    
    # Test connectivity first
    connectivity = test_mcp_connectivity()
    print("MCP Server Status:")
    for server, status in connectivity.items():
        print(f"  {server}: {status.get('status', 'unknown')}")
    
    # Example 1: Subdomain enumeration with ExternalAttacker
    print("\n1. Subdomain Enumeration with ExternalAttacker-MCP")
    if connectivity.get("external_attacker", {}).get("status") == "connected":
        external_tool = ExternalAttackerTool()
        result = external_tool._run(
            target="example.com",
            scan_type="subdomain",
            options={
                "wordlist": "common",
                "timeout": 60
            }
        )
        print(f"   Result: {result}")
    else:
        print("   ⚠ ExternalAttacker-MCP not available")
    
    # Example 2: Vulnerability scanning with Nuclei
    print("\n2. Vulnerability Scanning with Nuclei-MCP")
    if connectivity.get("nuclei", {}).get("status") == "connected":
        nuclei_tool = NucleiScanTool()
        result = nuclei_tool._run(
            target="https://example.com",
            severity=["critical", "high"],
            tags=["cve", "exposure"]
        )
        print(f"   Result: {result}")
    else:
        print("   ⚠ Nuclei-MCP not available")


def example_crew_integration():
    """
    Example of using CrewAI with MCP integration
    """
    print("\n🤖 CrewAI with MCP Integration Example")
    print("=" * 40)
    
    # Create a security crew with MCP enabled
    print("Creating security crew with MCP integration...")
    crew = SecurityCrewBuilder.create_standard_scan_crew("example.com")
    
    print(f"Crew configuration:")
    print(f"  Domain: {crew.domain}")
    print(f"  Scan Type: {crew.scan_type}")
    print(f"  MCP Enabled: {crew.enable_mcp}")
    print(f"  Priority: {crew.priority}")
    
    # Note: We're not actually running the crew here as it would be a full scan
    print("\nTo run the full crew:")
    print("  result = crew.run()")
    print("  This will execute all agents and tasks with MCP tool integration")


def example_agent_configuration():
    """
    Example of how agents use MCP tools
    """
    print("\n👥 Agent MCP Tool Configuration")
    print("=" * 40)
    
    from src.tools.security_tools import get_custom_security_tools
    from src.tools.mcp_client import get_mcp_tools
    
    # Get all available tools
    custom_tools = get_custom_security_tools()
    print(f"Custom tools available: {len(custom_tools)}")
    for tool in custom_tools[:3]:  # Show first 3
        print(f"  • {tool.name}")
    
    try:
        mcp_tools = get_mcp_tools()
        print(f"MCP tools available: {len(mcp_tools)}")
        for tool in mcp_tools:
            print(f"  • {tool.name}")
    except Exception as e:
        print(f"MCP tools not available: {e}")


def main():
    """
    Main example runner
    """
    print("🚀 CrewAI MCP Integration Examples")
    print("=" * 50)
    print("This script demonstrates how to use MCP servers with CrewAI")
    print("Make sure your MCP servers are running:")
    print("  • ExternalAttacker-MCP on localhost:1445")
    print("  • Nuclei-MCP on localhost:3000")
    print()
    
    try:
        example_mcp_direct_usage()
        example_crew_integration()
        example_agent_configuration()
        
        print("\n" + "=" * 50)
        print("✅ Examples completed successfully!")
        print("\nNext steps:")
        print("1. Run 'python test_mcp.py' to test connectivity")
        print("2. Use 'python src/main.py <domain>' to run full scans")
        print("3. Check the results directory for outputs")
        
    except Exception as e:
        print(f"\n❌ Error running examples: {e}")
        print("Make sure:")
        print("1. All dependencies are installed (pip install -r requirements.txt)")
        print("2. MCP servers are running and accessible")
        print("3. Configuration is properly set up")


if __name__ == "__main__":
    main()
