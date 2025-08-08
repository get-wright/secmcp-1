from .reconnaissance import ReconnaissanceAgents
from .vulnerability import VulnerabilityAgents

__all__ = ['ReconnaissanceAgents', 'VulnerabilityAgents']


def get_all_agent_types():
    """
    Returns a dictionary of all available agent types
    """
    return {
        'reconnaissance': {
            'subdomain': ReconnaissanceAgents.create_subdomain_agent,
            'port_scanner': ReconnaissanceAgents.create_port_scanner_agent,
            'web_analyzer': ReconnaissanceAgents.create_web_analyzer_agent,
            'osint': ReconnaissanceAgents.create_osint_agent
        },
        'vulnerability': {
            'scanner': VulnerabilityAgents.create_vulnerability_scanner_agent,
            'analyzer': VulnerabilityAgents.create_security_analyzer_agent,
            'exploit_researcher': VulnerabilityAgents.create_exploit_researcher_agent,
            'compliance': VulnerabilityAgents.create_compliance_auditor_agent
        }
    }
