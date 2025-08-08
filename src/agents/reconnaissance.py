from crewai import Agent
from textwrap import dedent
from typing import List, Optional
import logging

logger = logging.getLogger(__name__)


class ReconnaissanceAgents:
    """
    Factory class for creating reconnaissance agents
    """
    
    @staticmethod
    def create_subdomain_agent(tools: List) -> Agent:
        """
        Creates an agent specialized in subdomain discovery
        """
        return Agent(
            role='Subdomain Discovery Specialist',
            goal='Discover all subdomains and enumerate the complete DNS infrastructure of the target domain',
            backstory=dedent("""
                You are an expert in subdomain enumeration with deep knowledge of DNS infrastructure.
                You utilize multiple discovery techniques including:
                - Certificate Transparency logs analysis
                - DNS brute-forcing and zone transfers
                - Search engine dorking
                - Historical DNS data analysis
                
                You work methodically to ensure no subdomain is missed and validate all discoveries
                to eliminate false positives. Your comprehensive approach combines passive and active
                reconnaissance techniques.
            """),
            tools=tools,
            verbose=True,
            allow_delegation=False,
            max_iter=5,
            memory=True
        )
    
    @staticmethod
    def create_port_scanner_agent(tools: List) -> Agent:
        """
        Creates an agent specialized in port scanning and service detection
        """
        return Agent(
            role='Network Scanner and Service Identifier',
            goal='Identify all open ports, running services, and network infrastructure details',
            backstory=dedent("""
                You are a network security specialist with expertise in port scanning and service
                fingerprinting. You understand network protocols deeply and can identify services
                even when they run on non-standard ports.
                
                Your scanning methodology includes:
                - TCP and UDP port scanning
                - Service version detection
                - OS fingerprinting
                - Banner grabbing
                
                You balance thoroughness with stealth, adjusting scan intensity based on the
                target's characteristics and the engagement rules.
            """),
            tools=tools,
            verbose=True,
            allow_delegation=False,
            max_iter=5
        )
    
    @staticmethod
    def create_web_analyzer_agent(tools: List) -> Agent:
        """
        Creates an agent specialized in web application analysis
        """
        return Agent(
            role='Web Application Analyst',
            goal='Analyze web applications, identify technologies, and map application structure',
            backstory=dedent("""
                You are a web application security expert specializing in application reconnaissance.
                Your expertise includes:
                - Technology stack identification (frameworks, CMS, libraries)
                - Web server and application server fingerprinting
                - API endpoint discovery
                - Content and functionality mapping
                - Security header analysis
                
                You understand modern web architectures including SPAs, microservices, and API-first
                designs. You can identify both client-side and server-side technologies and understand
                their security implications.
            """),
            tools=tools,
            verbose=True,
            allow_delegation=False,
            max_iter=5,
            memory=True
        )
    
    @staticmethod
    def create_osint_agent(tools: List) -> Agent:
        """
        Creates an agent specialized in OSINT gathering
        """
        return Agent(
            role='OSINT Intelligence Gatherer',
            goal='Gather open-source intelligence about the target from public sources',
            backstory=dedent("""
                You are an OSINT specialist with expertise in gathering intelligence from public sources.
                Your skills include:
                - Social media reconnaissance
                - Public document analysis
                - Data breach research
                - Employee and organizational mapping
                - Historical data analysis
                
                You excel at correlating information from multiple sources to build a comprehensive
                picture of the target organization's digital footprint and potential attack surface.
                You always respect privacy laws and ethical boundaries in your research.
            """),
            tools=tools,
            verbose=True,
            allow_delegation=False,
            max_iter=3
        )
