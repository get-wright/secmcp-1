import subprocess
import json
import logging
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
import asyncio
import aiohttp

from .crtsh_tool import CrtShTool

logger = logging.getLogger(__name__)


class WhoisInput(BaseModel):
    """Input for WHOIS lookup tool."""
    domain: str = Field(..., description="Domain to perform WHOIS lookup on")


class WhoisTool(BaseTool):
    """
    Tool for performing WHOIS lookups
    """
    name: str = "WHOIS Lookup"
    description: str = "Performs WHOIS lookup to get domain registration information"
    args_schema: type = WhoisInput

    def _run(self, domain: str) -> Dict[str, Any]:
        """Execute WHOIS lookup"""
        try:
            import whois
            
            logger.info(f"Performing WHOIS lookup for: {domain}")
            w = whois.whois(domain)
            
            return {
                "status": "success",
                "domain": domain,
                "registrar": w.registrar,
                "creation_date": str(w.creation_date) if w.creation_date else None,
                "expiration_date": str(w.expiration_date) if w.expiration_date else None,
                "name_servers": w.name_servers if w.name_servers else [],
                "emails": w.emails if w.emails else [],
                "org": w.org,
                "country": w.country
            }
        except Exception as e:
            logger.error(f"WHOIS lookup failed: {e}")
            return {
                "status": "error",
                "message": str(e),
                "domain": domain
            }


class DNSEnumerationInput(BaseModel):
    """Input for DNS enumeration tool."""
    domain: str = Field(..., description="Domain to enumerate DNS records for")
    record_types: List[str] = Field(
        default=["A", "AAAA", "MX", "TXT", "NS", "SOA"],
        description="DNS record types to query"
    )


class DNSEnumerationTool(BaseTool):
    """
    Tool for DNS record enumeration
    """
    name: str = "DNS Enumeration"
    description: str = "Enumerates various DNS records for a domain"
    args_schema: type = DNSEnumerationInput

    def _run(self, domain: str, record_types: List[str]) -> Dict[str, Any]:
        """Execute DNS enumeration"""
        try:
            import dns.resolver
            
            logger.info(f"Enumerating DNS records for: {domain}")
            results = {}
            
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 10
            
            for record_type in record_types:
                try:
                    answers = resolver.resolve(domain, record_type)
                    results[record_type] = [str(rdata) for rdata in answers]
                except dns.resolver.NXDOMAIN:
                    results[record_type] = ["Domain does not exist"]
                except dns.resolver.NoAnswer:
                    results[record_type] = []
                except Exception as e:
                    results[record_type] = [f"Error: {str(e)}"]
            
            return {
                "status": "success",
                "domain": domain,
                "records": results
            }
            
        except ImportError:
            logger.warning("dnspython not installed, falling back to system dig")
            return self._fallback_dns_enum(domain, record_types)
        except Exception as e:
            logger.error(f"DNS enumeration failed: {e}")
            return {
                "status": "error",
                "message": str(e),
                "domain": domain
            }
    
    def _fallback_dns_enum(self, domain: str, record_types: List[str]) -> Dict[str, Any]:
        """Fallback DNS enumeration using system dig command"""
        results = {}
        
        for record_type in record_types:
            try:
                cmd = ["dig", "+short", domain, record_type]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0 and result.stdout:
                    results[record_type] = result.stdout.strip().split('\n')
                else:
                    results[record_type] = []
            except Exception as e:
                results[record_type] = [f"Error: {str(e)}"]
        
        return {
            "status": "success",
            "domain": domain,
            "records": results
        }


class SecurityHeadersInput(BaseModel):
    """Input for security headers check tool."""
    url: str = Field(..., description="URL to check security headers for")


class SecurityHeadersTool(BaseTool):
    """
    Tool for checking security headers
    """
    name: str = "Security Headers Check"
    description: str = "Checks HTTP security headers for a given URL"
    args_schema: type = SecurityHeadersInput

    def _run(self, url: str) -> Dict[str, Any]:
        """Check security headers"""
        import requests
        
        # Ensure URL has protocol
        if not url.startswith(('http://', 'https://')):
            url = f'https://{url}'
        
        try:
            logger.info(f"Checking security headers for: {url}")
            response = requests.head(url, timeout=10, allow_redirects=True)
            
            # List of important security headers to check
            security_headers = {
                'Strict-Transport-Security': 'HSTS',
                'X-Content-Type-Options': 'Content Type Options',
                'X-Frame-Options': 'Frame Options',
                'Content-Security-Policy': 'CSP',
                'X-XSS-Protection': 'XSS Protection',
                'Referrer-Policy': 'Referrer Policy',
                'Permissions-Policy': 'Permissions Policy',
                'X-Permitted-Cross-Domain-Policies': 'Cross Domain Policies'
            }
            
            present_headers = {}
            missing_headers = []
            
            for header, description in security_headers.items():
                if header in response.headers:
                    present_headers[header] = {
                        'description': description,
                        'value': response.headers[header]
                    }
                else:
                    missing_headers.append({
                        'header': header,
                        'description': description
                    })
            
            # Calculate security score
            score = (len(present_headers) / len(security_headers)) * 100
            
            return {
                "status": "success",
                "url": url,
                "score": round(score, 2),
                "present_headers": present_headers,
                "missing_headers": missing_headers,
                "server": response.headers.get('Server', 'Not disclosed'),
                "powered_by": response.headers.get('X-Powered-By', 'Not disclosed')
            }
            
        except Exception as e:
            logger.error(f"Security headers check failed: {e}")
            return {
                "status": "error",
                "message": str(e),
                "url": url
            }


class SubdomainTakeoverInput(BaseModel):
    """Input for subdomain takeover check."""
    subdomains: List[str] = Field(..., description="List of subdomains to check")


class SubdomainTakeoverTool(BaseTool):
    """
    Tool for checking potential subdomain takeovers
    """
    name: str = "Subdomain Takeover Check"
    description: str = "Checks for potential subdomain takeover vulnerabilities"
    args_schema: type = SubdomainTakeoverInput

    def _run(self, subdomains: List[str]) -> Dict[str, Any]:
        """Check for subdomain takeovers"""
        import dns.resolver
        
        vulnerable = []
        checked = []
        
        # Common fingerprints for subdomain takeover
        takeover_fingerprints = {
            'github.io': ['There isn\'t a GitHub Pages site here'],
            'amazonaws.com': ['NoSuchBucket', 'The specified bucket does not exist'],
            'heroku': ['No such app', 'There\'s nothing here, yet'],
            'shopify': ['Sorry, this shop is currently unavailable'],
            'tumblr.com': ['Whatever you were looking for doesn\'t currently exist'],
            'wordpress.com': ['Do you want to register'],
            'cargo.site': ['404 Not Found'],
            'fastly.net': ['Fastly error: unknown domain'],
            'ghost.io': ['The thing you were looking for is no longer here'],
            'surge.sh': ['project not found']
        }
        
        for subdomain in subdomains[:20]:  # Limit to 20 for performance
            try:
                # Check CNAME records
                answers = dns.resolver.resolve(subdomain, 'CNAME')
                cname = str(answers[0].target)
                
                # Check against known vulnerable services
                for service, fingerprints in takeover_fingerprints.items():
                    if service in cname:
                        # Try to fetch the subdomain
                        try:
                            import requests
                            response = requests.get(f'http://{subdomain}', timeout=5)
                            for fingerprint in fingerprints:
                                if fingerprint in response.text:
                                    vulnerable.append({
                                        'subdomain': subdomain,
                                        'cname': cname,
                                        'service': service,
                                        'fingerprint': fingerprint
                                    })
                                    break
                        except:
                            pass
                
                checked.append({
                    'subdomain': subdomain,
                    'cname': cname,
                    'status': 'checked'
                })
                
            except Exception as e:
                checked.append({
                    'subdomain': subdomain,
                    'status': f'error: {str(e)}'
                })
        
        return {
            "status": "success",
            "total_checked": len(checked),
            "vulnerabilities_found": len(vulnerable),
            "vulnerable_subdomains": vulnerable,
            "checked_subdomains": checked
        }


# Utility function to get all custom tools
def get_custom_security_tools():
    """
    Returns a list of all custom security tool instances
    """
    custom_tools = [
        CrtShTool(),
        WhoisTool(),
        DNSEnumerationTool(),
        SecurityHeadersTool(),
        SubdomainTakeoverTool()
    ]
    
    # Add MCP tools if available
    try:
        from .mcp_client import get_mcp_tools
        mcp_tools = get_mcp_tools()
        custom_tools.extend(mcp_tools)
        logger.info(f"Added {len(mcp_tools)} MCP tools")
    except ImportError as e:
        logger.warning(f"MCP tools not available: {e}")
    except Exception as e:
        logger.error(f"Error loading MCP tools: {e}")
    
    return custom_tools
