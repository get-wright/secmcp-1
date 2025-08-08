#!/usr/bin/env python3
"""
Test script to verify MCP server connectivity and functionality
"""

import sys
import os
import json
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from src.config.settings import MCP_SERVERS, validate_configuration
from src.tools.mcp_client import test_mcp_connectivity, ExternalAttackerTool, NucleiScanTool


def main():
    """
    Main test function
    """
    print("🧪 MCP Server Connectivity Test")
    print("=" * 50)
    
    # Test configuration
    print("\n1. Testing Configuration...")
    try:
        validate_configuration()
        print("✓ Configuration is valid")
    except Exception as e:
        print(f"✗ Configuration error: {e}")
        return False
    
    # Test MCP server connectivity
    print("\n2. Testing MCP Server Connectivity...")
    connectivity_results = test_mcp_connectivity()
    
    all_connected = True
    for server_name, result in connectivity_results.items():
        status = result.get("status", "unknown")
        if status == "connected":
            print(f"✓ {server_name}: Connected ({result.get('url')})")
        elif status == "disabled":
            print(f"⚠ {server_name}: Disabled")
        else:
            print(f"✗ {server_name}: {status} - {result.get('error', 'Unknown error')}")
            all_connected = False
    
    if not any(r.get("status") == "connected" for r in connectivity_results.values()):
        print("\n⚠ No MCP servers are connected. Check that the servers are running:")
        print("   - ExternalAttacker-MCP should be running on localhost:1445")
        print("   - Nuclei-MCP should be running on localhost:3000")
        return False
    
    # Test ExternalAttacker MCP
    print("\n3. Testing ExternalAttacker MCP...")
    if connectivity_results.get("external_attacker", {}).get("status") == "connected":
        try:
            external_tool = ExternalAttackerTool()
            test_result = external_tool._run(
                target="example.com",
                scan_type="subdomain",
                options={"timeout": 10}
            )
            print(f"✓ ExternalAttacker test successful")
            print(f"   Result type: {type(test_result)}")
            if isinstance(test_result, dict) and "result" in test_result:
                print(f"   Has result data: {bool(test_result['result'])}")
        except Exception as e:
            print(f"✗ ExternalAttacker test failed: {e}")
            all_connected = False
    else:
        print("⚠ ExternalAttacker not available for testing")
    
    # Test Nuclei MCP
    print("\n4. Testing Nuclei MCP...")
    if connectivity_results.get("nuclei", {}).get("status") == "connected":
        try:
            nuclei_tool = NucleiScanTool()
            test_result = nuclei_tool._run(
                target="https://example.com",
                severity=["info"],  # Use low severity for testing
                templates=[]
            )
            print(f"✓ Nuclei test successful")
            print(f"   Result type: {type(test_result)}")
            if isinstance(test_result, dict) and "result" in test_result:
                print(f"   Has result data: {bool(test_result['result'])}")
        except Exception as e:
            print(f"✗ Nuclei test failed: {e}")
            all_connected = False
    else:
        print("⚠ Nuclei not available for testing")
    
    # Summary
    print("\n" + "=" * 50)
    if all_connected:
        print("🎉 All tests passed! MCP integration is working correctly.")
        print("\nYour CrewAI setup can now use:")
        print("   • ExternalAttacker-MCP for reconnaissance")
        print("   • Nuclei-MCP for vulnerability scanning")
    else:
        print("⚠ Some tests failed. Check the errors above and ensure:")
        print("   1. MCP servers are running on the correct ports")
        print("   2. No firewall is blocking the connections")
        print("   3. The servers are properly configured")
    
    return all_connected


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
