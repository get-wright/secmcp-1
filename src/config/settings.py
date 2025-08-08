import os
from pathlib import Path
from typing import Optional, Dict, Any
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# ==================== PATH CONFIGURATION ====================
# Project paths
PROJECT_ROOT = Path(__file__).parent.parent.parent
SRC_DIR = PROJECT_ROOT / "src"
RESULTS_DIR = PROJECT_ROOT / "results"
LOGS_DIR = PROJECT_ROOT / "logs"
CACHE_DIR = PROJECT_ROOT / ".cache"

# Create necessary directories
RESULTS_DIR.mkdir(exist_ok=True, parents=True)
LOGS_DIR.mkdir(exist_ok=True, parents=True)
CACHE_DIR.mkdir(exist_ok=True, parents=True)

# MCP Server paths
EXTERNAL_ATTACKER_PATH = os.getenv("EXTERNAL_ATTACKER_PATH")
NUCLEI_MCP_PATH = os.getenv("NUCLEI_MCP_PATH")

# MCP Server endpoints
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

# ==================== API CONFIGURATION ====================
# LLM API Keys
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
GROQ_API_KEY = os.getenv("GROQ_API_KEY")

# Default LLM configuration
DEFAULT_LLM_PROVIDER = os.getenv("DEFAULT_LLM_PROVIDER", "openai")
DEFAULT_LLM_MODEL = os.getenv("DEFAULT_LLM_MODEL", "gpt-4-turbo-preview")
DEFAULT_TEMPERATURE = float(os.getenv("DEFAULT_TEMPERATURE", "0.1"))

# ==================== SECURITY SETTINGS ====================
# MCP Security
MCP_ALLOW_SYSTEM_ACCESS = int(os.getenv("MCP_ALLOW_SYSTEM_ACCESS", "0"))
MCP_TIMEOUT = int(os.getenv("MCP_TIMEOUT", "300"))  # seconds
MCP_MAX_RETRIES = int(os.getenv("MCP_MAX_RETRIES", "3"))

# Scanning limits
SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT", "300"))  # seconds per tool
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "5"))
RATE_LIMIT_RPM = int(os.getenv("RATE_LIMIT_RPM", "10"))  # requests per minute

# Target restrictions
ALLOWED_PORTS = os.getenv("ALLOWED_PORTS", "80,443,8080,8443,3000,5000,8000")
BLOCKED_DOMAINS = os.getenv("BLOCKED_DOMAINS", "localhost,127.0.0.1,0.0.0.0").split(",")

# ==================== LOGGING CONFIGURATION ====================
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
LOG_FILE_MAX_SIZE = 10 * 1024 * 1024  # 10MB
LOG_FILE_BACKUP_COUNT = 5

# ==================== TOOL CONFIGURATION ====================
# External tool paths (populated from Go bin)
GO_BIN = Path(os.popen("go env GOPATH").read().strip()) / "bin" if os.popen("go env GOPATH").read().strip() else None

TOOL_PATHS = {
    "subfinder": str(GO_BIN / "subfinder") if GO_BIN else "subfinder",
    "nuclei": str(GO_BIN / "nuclei") if GO_BIN else "nuclei",
    "httpx": str(GO_BIN / "httpx") if GO_BIN else "httpx",
    "naabu": str(GO_BIN / "naabu") if GO_BIN else "naabu",
    "dnsx": str(GO_BIN / "dnsx") if GO_BIN else "dnsx",
    "tlsx": str(GO_BIN / "tlsx") if GO_BIN else "tlsx",
    "cdncheck": str(GO_BIN / "cdncheck") if GO_BIN else "cdncheck",
    "ffuf": str(GO_BIN / "ffuf") if GO_BIN else "ffuf",
    "gobuster": str(GO_BIN / "gobuster") if GO_BIN else "gobuster"
}

# Tool timeout settings
TOOL_TIMEOUTS = {
    "subfinder": 120,
    "nuclei": 600,
    "httpx": 300,
    "naabu": 300,
    "dnsx": 120,
    "tlsx": 120,
    "cdncheck": 60,
    "ffuf": 300,
    "gobuster": 300
}

# ==================== SCAN PROFILES ====================
SCAN_PROFILES = {
    "quick": {
        "description": "Fast reconnaissance scan",
        "agents": ["subdomain", "web_analyzer"],
        "tools": ["crtsh", "httpx", "dnsx"],
        "timeout": 600,
        "enable_mcp": False
    },
    "standard": {
        "description": "Standard security assessment",
        "agents": ["subdomain", "port_scanner", "web_analyzer", "vulnerability_scanner"],
        "tools": ["all"],
        "timeout": 1800,
        "enable_mcp": True
    },
    "deep": {
        "description": "Comprehensive deep scan",
        "agents": ["all"],
        "tools": ["all"],
        "timeout": 3600,
        "enable_mcp": True
    },
    "compliance": {
        "description": "Compliance-focused assessment",
        "agents": ["subdomain", "web_analyzer", "compliance_auditor"],
        "tools": ["selective"],
        "timeout": 2400,
        "enable_mcp": True
    }
}

# ==================== REPORTING CONFIGURATION ====================
REPORT_FORMATS = ["markdown", "json", "html", "pdf"]
DEFAULT_REPORT_FORMAT = "markdown"
INCLUDE_TECHNICAL_DETAILS = True
INCLUDE_REMEDIATION_STEPS = True
INCLUDE_RISK_MATRIX = True

# Report templates directory
TEMPLATES_DIR = SRC_DIR / "templates"
if not TEMPLATES_DIR.exists():
    TEMPLATES_DIR.mkdir(parents=True)

# ==================== NUCLEI CONFIGURATION ====================
NUCLEI_TEMPLATES_DIR = Path.home() / "nuclei-templates"
NUCLEI_SEVERITY_FILTER = os.getenv("NUCLEI_SEVERITY_FILTER", "critical,high,medium")
NUCLEI_TEMPLATE_TAGS = os.getenv("NUCLEI_TEMPLATE_TAGS", "cve,exposed-panels,misconfig,vulns")
NUCLEI_RATE_LIMIT = int(os.getenv("NUCLEI_RATE_LIMIT", "150"))

# ==================== VALIDATION CONFIGURATION ====================
# Input validation patterns
DOMAIN_REGEX = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
IP_REGEX = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
URL_REGEX = r'^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)$'

# ==================== CACHE CONFIGURATION ====================
CACHE_ENABLED = True
CACHE_EXPIRY_HOURS = int(os.getenv("CACHE_EXPIRY_HOURS", "24"))
CACHE_MAX_SIZE_MB = int(os.getenv("CACHE_MAX_SIZE_MB", "100"))

# ==================== NOTIFICATION CONFIGURATION ====================
ENABLE_NOTIFICATIONS = os.getenv("ENABLE_NOTIFICATIONS", "false").lower() == "true"
NOTIFICATION_WEBHOOK = os.getenv("NOTIFICATION_WEBHOOK")
NOTIFICATION_EMAIL = os.getenv("NOTIFICATION_EMAIL")

# ==================== HELPER FUNCTIONS ====================
def get_llm_config() -> Dict[str, Any]:
    """
    Get LLM configuration based on available API keys
    """
    if DEFAULT_LLM_PROVIDER == "openai" and OPENAI_API_KEY:
        return {
            "provider": "openai",
            "model": DEFAULT_LLM_MODEL,
            "api_key": OPENAI_API_KEY,
            "temperature": DEFAULT_TEMPERATURE
        }
    elif DEFAULT_LLM_PROVIDER == "anthropic" and ANTHROPIC_API_KEY:
        return {
            "provider": "anthropic",
            "model": "claude-3-opus-20240229",
            "api_key": ANTHROPIC_API_KEY,
            "temperature": DEFAULT_TEMPERATURE
        }
    elif DEFAULT_LLM_PROVIDER == "groq" and GROQ_API_KEY:
        return {
            "provider": "groq",
            "model": "mixtral-8x7b-32768",
            "api_key": GROQ_API_KEY,
            "temperature": DEFAULT_TEMPERATURE
        }
    else:
        raise ValueError("No valid LLM provider configured. Please set API keys in .env file")

def validate_configuration():
    """
    Validate that all required configuration is present
    """
    errors = []
    
    # Check for at least one LLM API key
    if not any([OPENAI_API_KEY, ANTHROPIC_API_KEY, GROQ_API_KEY]):
        errors.append("No LLM API key found. Please set OPENAI_API_KEY, ANTHROPIC_API_KEY, or GROQ_API_KEY")
    
    # Check MCP server availability
    if MCP_SERVERS:
        import requests
        for server_name, config in MCP_SERVERS.items():
            if config.get("enabled", True):
                try:
                    response = requests.get(config["url"], timeout=5)
                    if response.status_code == 200:
                        print(f"✓ MCP server '{server_name}' is accessible at {config['url']}")
                    else:
                        print(f"⚠ MCP server '{server_name}' returned status {response.status_code}")
                except Exception as e:
                    print(f"⚠ MCP server '{server_name}' at {config['url']} not accessible: {e}")
    
    # Check if MCP server paths are configured (for legacy support)
    if not EXTERNAL_ATTACKER_PATH and not NUCLEI_MCP_PATH and not MCP_SERVERS:
        print("Warning: No MCP server configuration found. MCP features will be disabled.")
    
    # Check if results directory is writable
    try:
        test_file = RESULTS_DIR / ".test"
        test_file.touch()
        test_file.unlink()
    except Exception as e:
        errors.append(f"Results directory is not writable: {e}")
    
    if errors:
        raise ValueError("Configuration errors:\n" + "\n".join(errors))
    
    return True

# ==================== EXPORT CONFIGURATION ====================
def get_config() -> Dict[str, Any]:
    """
    Get complete configuration as dictionary
    """
    return {
        "paths": {
            "project_root": str(PROJECT_ROOT),
            "results": str(RESULTS_DIR),
            "logs": str(LOGS_DIR),
            "cache": str(CACHE_DIR),
            "mcp_servers": {
                "external_attacker": EXTERNAL_ATTACKER_PATH,
                "nuclei": NUCLEI_MCP_PATH
            }
        },
        "mcp": {
            "servers": MCP_SERVERS,
            "security": {
                "allow_system_access": MCP_ALLOW_SYSTEM_ACCESS,
                "timeout": MCP_TIMEOUT,
                "max_retries": MCP_MAX_RETRIES
            }
        },
        "llm": get_llm_config(),
        "security": {
            "mcp_allow_system_access": MCP_ALLOW_SYSTEM_ACCESS,
            "scan_timeout": SCAN_TIMEOUT,
            "max_concurrent_scans": MAX_CONCURRENT_SCANS,
            "rate_limit": RATE_LIMIT_RPM
        },
        "tools": TOOL_PATHS,
        "scan_profiles": SCAN_PROFILES,
        "reporting": {
            "formats": REPORT_FORMATS,
            "default_format": DEFAULT_REPORT_FORMAT,
            "include_technical": INCLUDE_TECHNICAL_DETAILS,
            "include_remediation": INCLUDE_REMEDIATION_STEPS
        }
    }

# Validate configuration on import
if __name__ != "__main__":
    try:
        validate_configuration()
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Please check your .env file and environment setup")
