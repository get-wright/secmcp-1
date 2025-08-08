import requests
import json
import logging
import os
from datetime import datetime
from typing import Type, List, Dict, Any
from pydantic import BaseModel, Field
from crewai.tools import BaseTool

logger = logging.getLogger(__name__)


class CrtShInput(BaseModel):
    """Input for the crt.sh subdomain search tool."""
    domain: str = Field(
        ..., 
        description="The domain to search for subdomains on crt.sh (e.g., example.com)"
    )
    include_expired: bool = Field(
        default=False,
        description="Include expired certificates in the search"
    )


class CrtShTool(BaseTool):
    """
    Tool for querying Certificate Transparency logs via crt.sh
    """
    name: str = "Certificate Transparency Search"
    description: str = (
        "Searches crt.sh certificate transparency logs for subdomains of a given domain using the JSON API. "
        "Saves the raw JSON response to the results directory and provides detailed analysis including "
        "subdomain enumeration, certificate issuer statistics, and security insights."
    )
    args_schema: Type = CrtShInput

    def _run(self, domain: str, include_expired: bool = False) -> Dict[str, Any]:
        """
        Execute the crt.sh search and save results
        """
        url = f"https://crt.sh/json?q={domain}"
        
        if include_expired:
            url += "&expired=on"
        
        try:
            logger.info(f"Querying crt.sh for domain: {domain}")
            response = requests.get(url, timeout=30, headers={
                'User-Agent': 'Mozilla/5.0 (Security Reconnaissance Bot)'
            })
            response.raise_for_status()

            if not response.text:
                return {
                    "status": "no_data",
                    "message": "No data returned from crt.sh",
                    "subdomains": [],
                    "analysis": {}
                }

            # Save raw JSON response
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            results_dir = os.path.join(os.getcwd(), "results")
            os.makedirs(results_dir, exist_ok=True)
            
            json_filename = f"crtsh_{domain.replace('.', '_')}_{timestamp}.json"
            json_filepath = os.path.join(results_dir, json_filename)
            
            data = response.json()
            
            with open(json_filepath, 'w') as f:
                json.dump(data, f, indent=2, default=str)
            
            logger.info(f"Saved crt.sh results to {json_filepath}")
            
            # Analyze the data
            analysis_result = self._analyze_certificates(data, domain)
            analysis_result["saved_file"] = json_filepath
            
            return analysis_result

        except requests.exceptions.Timeout:
            logger.error(f"Timeout while querying crt.sh for {domain}")
            return {
                "status": "error",
                "message": "Request timed out",
                "subdomains": [],
                "analysis": {}
            }
        except requests.exceptions.RequestException as e:
            logger.error(f"Error connecting to crt.sh: {e}")
            return {
                "status": "error",
                "message": f"Error connecting to crt.sh: {str(e)}",
                "subdomains": [],
                "analysis": {}
            }
        except json.JSONDecodeError as e:
            logger.error(f"Error parsing crt.sh response: {e}")
            return {
                "status": "error",
                "message": "Error parsing response from crt.sh",
                "subdomains": [],
                "analysis": {}
            }

    def _analyze_certificates(self, data: List[Dict], domain: str) -> Dict[str, Any]:
        """
        Analyze the certificate data and extract insights
        """
        if not data:
            return {
                "status": "no_subdomains",
                "message": "No subdomains found in certificate transparency logs",
                "subdomains": [],
                "analysis": {}
            }
        
        subdomains = set()
        certificates = []
        issuers = {}
        cert_ages = []
        
        for entry in data:
            # Extract certificate information
            cert_info = {
                "id": entry.get("id"),
                "issuer_ca_id": entry.get("issuer_ca_id"),
                "issuer_name": entry.get("issuer_name"),
                "common_name": entry.get("common_name"),
                "name_value": entry.get("name_value"),
                "min_cert_id": entry.get("min_cert_id"),
                "min_entry_timestamp": entry.get("min_entry_timestamp"),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
                "serial_number": entry.get("serial_number")
            }
            certificates.append(cert_info)
            
            # Count issuers
            issuer = entry.get("issuer_name", "Unknown")
            issuers[issuer] = issuers.get(issuer, 0) + 1
            
            # Extract domain names
            names = entry.get('name_value', '').split('\n')
            for name in names:
                name = name.strip().lower()
                # Filter out wildcards and empty strings
                if name and not name.startswith('*.'):
                    subdomains.add(name)
                elif name.startswith('*.'):
                    # Add wildcard domain without the asterisk
                    clean_name = name[2:]
                    if clean_name:
                        subdomains.add(clean_name)
        
        sorted_subdomains = sorted(list(subdomains))
        
        # Filter subdomains that are actually related to the target domain
        relevant_subdomains = [
            sub for sub in sorted_subdomains 
            if sub.endswith(domain) or sub == domain
        ]
        
        # Create analysis summary
        analysis = {
            "total_certificates": len(certificates),
            "unique_subdomains": len(relevant_subdomains),
            "all_domains_found": len(sorted_subdomains),
            "top_issuers": dict(sorted(issuers.items(), key=lambda x: x[1], reverse=True)[:10]),
            "wildcard_certificates": len([c for c in certificates if c.get("name_value", "").find("*.") != -1]),
            "domain_breakdown": {
                "target_domain_subs": len(relevant_subdomains),
                "other_domains": len(sorted_subdomains) - len(relevant_subdomains)
            }
        }
        
        return {
            "status": "success",
            "domain": domain,
            "query_timestamp": datetime.now().isoformat(),
            "subdomains": relevant_subdomains,
            "all_domains": sorted_subdomains,
            "analysis": analysis,
            "sample_certificates": certificates[:10]  # Return first 10 certificates as sample
        }
