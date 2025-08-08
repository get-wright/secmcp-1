# MCP Integration Guide

This document explains how to integrate and use the Model Context Protocol (MCP) servers with your CrewAI security assessment setup.

## MCP Servers Configuration

Your setup integrates with two MCP servers:

### 1. ExternalAttacker-MCP
- **URL**: `http://localhost:1445`
- **Purpose**: External attack tools and reconnaissance capabilities
- **Server Script**: `ExternalAttacker-MCP.py` (FastMCP package)
- **Capabilities**: Subdomain enumeration, port scanning, reconnaissance

### 2. Nuclei-MCP
- **URL**: `http://localhost:3000`
- **Purpose**: Nuclei vulnerability scanner integration
- **Server Binary**: `nuclei-mcp` (compiled version)
- **Capabilities**: Vulnerability scanning with Nuclei templates

## Starting the MCP Servers

### ExternalAttacker-MCP
```bash
cd ~/mcp-servers/ExternalAttacker-MCP
python3 ExternalAttacker-MCP.py
```

The server will start and show:
```
╭─ FastMCP 2.0 ──────────────────────────────────────────────────────────────╮
│    🖥️  Server name:     docs                                                │
│    📦 Transport:       STDIO                                               │
│    🏎️  FastMCP version: 2.11.2                                              │
│    🤝 MCP version:     1.12.3                                              │
╰────────────────────────────────────────────────────────────────────────────╯
```

### Nuclei-MCP
```bash
cd ~/mcp-servers/nuclei-mcp
./nuclei-mcp
```

The server will start and show:
```
2025/08/08 14:51:14 Starting nuclei-scanner v1.0.0
2025/08/08 14:51:14 Server will listen on 127.0.0.1:3000
2025/08/08 14:51:14 Initializing cache with expiry: 1h0m0s
```

## Configuration

The MCP servers are configured in `src/config/settings.py`:

```python
MCP_SERVERS = {
    "external_attacker": {
        "url": "http://localhost:1445",
        "name": "ExternalAttacker-MCP",
        "description": "External attack tools and reconnaissance capabilities",
        "enabled": True,
        "timeout": 30
    },
    "nuclei": {
        "url": "http://localhost:3000", 
        "name": "Nuclei-MCP",
        "description": "Nuclei vulnerability scanner integration",
        "enabled": True,
        "timeout": 60
    }
}
```

## Testing MCP Integration

### 1. Run the connectivity test:
```bash
python test_mcp.py
```

This will:
- Test configuration validity
- Check MCP server connectivity
- Perform basic tool tests
- Report status of all servers

### 2. Run usage examples:
```bash
python example_mcp_usage.py
```

This demonstrates:
- Direct MCP tool usage
- CrewAI integration examples
- Agent configuration with MCP tools

## Using MCP Tools in CrewAI

### Direct Tool Usage

```python
from src.tools.mcp_client import ExternalAttackerTool, NucleiScanTool

# Subdomain enumeration
external_tool = ExternalAttackerTool()
result = external_tool._run(
    target="example.com",
    scan_type="subdomain",
    options={"wordlist": "common", "timeout": 60}
)

# Vulnerability scanning
nuclei_tool = NucleiScanTool()
result = nuclei_tool._run(
    target="https://example.com",
    severity=["critical", "high"],
    tags=["cve", "exposure"]
)
```

### CrewAI Integration

```python
from src.crews.security_crew import SecurityCrewBuilder

# Create crew with MCP enabled (default)
crew = SecurityCrewBuilder.create_standard_scan_crew("example.com")

# Run the crew
result = crew.run()
```

### Available Scan Types

- **Quick Scan**: `create_quick_scan_crew()` - MCP disabled, custom tools only
- **Standard Scan**: `create_standard_scan_crew()` - MCP enabled, balanced approach
- **Deep Scan**: `create_deep_scan_crew()` - MCP enabled, comprehensive scan
- **Compliance Scan**: `create_compliance_crew()` - MCP enabled, compliance focus

## MCP Tool Capabilities

### ExternalAttacker-MCP Tools

- **Subdomain Enumeration**: `scan_type="subdomain"`
- **Port Scanning**: `scan_type="port"`
- **Vulnerability Discovery**: `scan_type="vuln"`
- **Full Reconnaissance**: `scan_type="reconnaissance"`
- **DNS Enumeration**: `scan_type="dns"`
- **Web Discovery**: `scan_type="web"`

### Nuclei-MCP Tools

- **Vulnerability Scanning**: Template-based vulnerability detection
- **Severity Filtering**: `["critical", "high", "medium", "low", "info"]`
- **Tag-based Scanning**: `["cve", "exposure", "misconfig", "vulns"]`
- **Custom Templates**: Specify specific templates to use

## Configuration Options

### Environment Variables

Create a `.env` file with:

```bash
# LLM Configuration
OPENAI_API_KEY=your_openai_key
# or
ANTHROPIC_API_KEY=your_anthropic_key
# or
GROQ_API_KEY=your_groq_key

# MCP Server paths (optional, for legacy STDIO mode)
EXTERNAL_ATTACKER_PATH=/path/to/ExternalAttacker-MCP.py
NUCLEI_MCP_PATH=/path/to/nuclei-mcp

# Security settings
MCP_ALLOW_SYSTEM_ACCESS=0
MCP_TIMEOUT=300
SCAN_TIMEOUT=300
MAX_CONCURRENT_SCANS=5
RATE_LIMIT_RPM=10
```

### Scan Profiles

Configured in `settings.py`:

```python
SCAN_PROFILES = {
    "quick": {
        "enable_mcp": False,
        "agents": ["subdomain", "web_analyzer"],
        "timeout": 600
    },
    "standard": {
        "enable_mcp": True,
        "agents": ["subdomain", "port_scanner", "web_analyzer", "vulnerability_scanner"],
        "timeout": 1800
    },
    "deep": {
        "enable_mcp": True,
        "agents": ["all"],
        "timeout": 3600
    }
}
```

## Usage Examples

### Command Line Usage

```bash
# Standard scan with MCP
python src/main.py example.com

# Quick scan without MCP
python src/main.py example.com --quick

# Deep scan with all tools
python src/main.py example.com --deep

# Disable MCP for any scan
python src/main.py example.com --no-mcp
```

### Programmatic Usage

```python
from src.crews.security_crew import SecurityCrew

# Custom crew configuration
crew = SecurityCrew(
    domain="example.com",
    scan_type="standard",
    priority="high",
    enable_mcp=True
)

result = crew.run()
```

## Troubleshooting

### Common Issues

1. **MCP Server Not Connected**
   - Ensure servers are running on correct ports
   - Check firewall settings
   - Verify no port conflicts

2. **Tool Import Errors**
   - Install all dependencies: `pip install -r requirements.txt`
   - Check Python path configuration

3. **Timeout Errors**
   - Increase timeout in MCP_SERVERS configuration
   - Check network connectivity

### Debug Commands

```bash
# Test connectivity
python test_mcp.py

# Check configuration
python -c "from src.config.settings import validate_configuration; validate_configuration()"

# List available tools
python -c "from src.tools.mcp_client import get_mcp_tools; print([t.name for t in get_mcp_tools()])"
```

### Log Files

Check logs in:
- `logs/` directory for CrewAI execution logs
- `results/` directory for scan results and execution logs

## Security Considerations

- MCP servers run on localhost only by default
- No system access allowed (`MCP_ALLOW_SYSTEM_ACCESS=0`)
- Rate limiting configured (`RATE_LIMIT_RPM=10`)
- Timeout protection on all requests
- Scan scope validation and restrictions

## Performance Tips

1. **Use appropriate scan profiles** for your needs
2. **Configure timeouts** based on your network
3. **Adjust rate limiting** for your target tolerance
4. **Monitor resource usage** during scans
5. **Cache results** when possible (built-in caching enabled)

## Integration with External Tools

The MCP integration allows seamless use of:
- **Subfinder** (via ExternalAttacker-MCP)
- **Nuclei** (via Nuclei-MCP)
- **Custom tools** (always available)
- **Additional MCP servers** (easy to add)

This creates a powerful, extensible security testing platform that combines AI-driven automation with proven security tools.
