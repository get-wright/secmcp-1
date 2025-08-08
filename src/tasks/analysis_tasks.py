from crewai import Task
from textwrap import dedent
from typing import List, Any, Optional
import logging

logger = logging.getLogger(__name__)


class AnalysisTasks:
    """
    Factory class for creating security analysis tasks
    """
    
    @staticmethod
    def create_technology_detection_task(agent: Any, assets_file: str) -> Task:
        """
        Creates a task for technology stack detection
        """
        return Task(
            description=dedent(f"""
                Analyze the technology stack of all web applications from the asset inventory.
                Load the consolidated assets from: {assets_file}
                
                For each web application:
                1. Use the 'basic_scan' tool with 'tech' tag for technology detection
                2. Identify all frameworks, libraries, and platforms
                3. Determine version numbers where possible
                4. Check for outdated or vulnerable components
                5. Map technologies to known CVEs
                
                Technology categories to identify:
                - Programming languages
                - Web frameworks
                - CMS platforms
                - JavaScript libraries
                - Database systems
                - Cache systems
                - CDN providers
                - Analytics and tracking
                - Security tools (WAF, etc.)
            """),
            expected_output=dedent("""
                Technology detection report in Markdown format:
                
                # Technology Stack Analysis
                
                ## Summary
                - Total applications analyzed: X
                - Unique technologies identified: Y
                - Vulnerable components found: Z
                
                ## Per-Application Analysis
                ### [Application URL]
                - **Technologies Detected:**
                  - Framework: [Name v.X.X]
                  - Language: [Name]
                  - Libraries: [List]
                - **Security Concerns:**
                  - Outdated components
                  - Known vulnerabilities
                - **Risk Level:** [High/Medium/Low]
                
                ## Vulnerable Components Summary
                [Table of components with CVEs]
                
                ## Recommendations
                - Priority updates needed
                - Security hardening suggestions
            """),
            agent=agent,
            input_file=assets_file,
            output_file="results/technology_analysis.md"
        )
    
    @staticmethod
    def create_vulnerability_scanning_task(agent: Any, priority: str = "high") -> Task:
        """
        Creates a task for vulnerability scanning
        """
        return Task(
            description=dedent(f"""
                Perform comprehensive vulnerability scanning on {priority} priority targets.
                
                Scanning methodology:
                1. Use 'nuclei_scan' tool with severity filters (critical, high)
                2. Focus on OWASP Top 10 vulnerabilities
                3. Check for misconfigurations
                4. Test for information disclosure
                5. Identify authentication weaknesses
                6. Check for injection vulnerabilities
                7. Test for XSS and CSRF
                8. Identify insecure direct object references
                
                For each vulnerability found:
                - Verify it's not a false positive
                - Determine the severity and impact
                - Document the affected component
                - Provide evidence/proof of concept
                - Suggest remediation steps
                
                Use templates for:
                - cves, exposures, vulnerabilities
                - misconfigurations, default-logins
                - file, logs, backups
                - technologies, panels
            """),
            expected_output=dedent("""
                # Vulnerability Assessment Report
                
                ## Executive Summary
                - Critical vulnerabilities: X
                - High severity: Y
                - Medium severity: Z
                - Low severity: W
                
                ## Critical Findings
                
                ### [Vulnerability Name]
                - **Severity:** Critical
                - **CVSS Score:** X.X
                - **Affected Asset:** [URL/IP]
                - **Description:** [Details]
                - **Impact:** [Business impact]
                - **Evidence:** [Proof/Screenshot]
                - **Remediation:** [Steps to fix]
                
                ## Vulnerability Matrix
                [Table showing all vulnerabilities by asset]
                
                ## Remediation Priority
                1. [Most critical fix]
                2. [Second priority]
                ...
                
                ## Technical Details
                [Detailed technical information for security team]
            """),
            agent=agent,
            context_files=["results/consolidated_assets.json"],
            output_file=f"results/vulnerability_scan_{priority}.md"
        )
    
    @staticmethod
    def create_exploit_research_task(agent: Any, vulnerabilities: List[str]) -> Task:
        """
        Creates a task for exploit research and validation
        """
        return Task(
            description=dedent(f"""
                Research and validate exploitation potential for discovered vulnerabilities.
                
                For each high/critical vulnerability:
                1. Search for existing exploits in public databases
                2. Analyze the exploitation complexity
                3. Determine prerequisites for successful exploitation
                4. Assess the potential impact if exploited
                5. Check if exploit code is publicly available
                6. Evaluate detection and prevention mechanisms
                
                Research sources:
                - Exploit-DB
                - Metasploit modules
                - GitHub repositories
                - Security advisories
                - Proof-of-concept publications
                
                DO NOT attempt actual exploitation. This is research only.
            """),
            expected_output=dedent("""
                # Exploit Research Report
                
                ## Overview
                - Vulnerabilities researched: X
                - Exploitable vulnerabilities: Y
                - Public exploits available: Z
                
                ## Exploitation Analysis
                
                ### [Vulnerability CVE/Name]
                - **Exploitability:** [Easy/Medium/Hard]
                - **Public Exploit:** [Yes/No]
                - **Exploit Sources:** [Links/References]
                - **Prerequisites:**
                  - Access level required
                  - Conditions needed
                - **Potential Impact:**
                  - Data compromise
                  - System access
                  - Service disruption
                - **Detection Methods:**
                  - Log indicators
                  - Network signatures
                - **Prevention:**
                  - Patches available
                  - Mitigation steps
                
                ## Attack Scenarios
                [Realistic attack chains using vulnerabilities]
                
                ## Defense Recommendations
                - Immediate actions required
                - Long-term security improvements
            """),
            agent=agent,
            dependencies=["vulnerability_scanning"]
        )
    
    @staticmethod
    def create_risk_assessment_task(agent: Any, context_tasks: List[Task]) -> Task:
        """
        Creates a task for comprehensive risk assessment
        """
        return Task(
            description=dedent("""
                Perform a comprehensive risk assessment based on all findings.
                
                Risk assessment methodology:
                1. Calculate risk scores using CVSS and business context
                2. Consider threat actor capabilities and motivations
                3. Evaluate existing security controls
                4. Assess business impact of potential breaches
                5. Determine likelihood of exploitation
                6. Create risk matrix and heat map
                
                Risk factors to consider:
                - Technical severity of vulnerabilities
                - Ease of exploitation
                - Asset criticality to business
                - Data sensitivity
                - Regulatory compliance requirements
                - Existing compensating controls
                - Threat landscape and actor interest
                
                Prioritize risks based on:
                - Impact × Likelihood
                - Business criticality
                - Regulatory requirements
                - Available remediation resources
            """),
            expected_output=dedent("""
                # Risk Assessment Report
                
                ## Executive Summary
                - Overall Risk Level: [Critical/High/Medium/Low]
                - Immediate Actions Required: X
                - High-Priority Remediations: Y
                
                ## Risk Matrix
                ```
                        Impact →
                   Low    Medium   High   Critical
                ┌──────┬────────┬──────┬──────────┐
            Low │  ○   │   ○    │  ●   │    ●     │
                ├──────┼────────┼──────┼──────────┤
         Medium │  ○   │   ●    │  ●   │    ●●    │
                ├──────┼────────┼──────┼──────────┤
           High │  ●   │   ●    │  ●●  │    ●●●   │
                ├──────┼────────┼──────┼──────────┤
       Critical │  ●   │   ●●   │  ●●● │    ●●●●  │
                └──────┴────────┴──────┴──────────┘
                   ↑ Likelihood
                ```
                
                ## Top Risks
                1. **[Risk Name]**
                   - Score: X.X/10
                   - Category: [Type]
                   - Affected Assets: [List]
                   - Business Impact: [Description]
                   - Remediation Priority: [Immediate/High/Medium/Low]
                
                ## Remediation Roadmap
                ### Immediate (0-7 days)
                - [Critical fixes]
                
                ### Short-term (1-4 weeks)
                - [High priority fixes]
                
                ### Medium-term (1-3 months)
                - [Medium priority improvements]
                
                ### Long-term (3+ months)
                - [Strategic security enhancements]
                
                ## Compliance Impact
                - [Regulatory requirements affected]
                - [Compliance gaps identified]
                
                ## Recommendations
                - Technical controls to implement
                - Process improvements needed
                - Training requirements
                - Budget considerations
            """),
            agent=agent,
            context=context_tasks,
            output_file="results/risk_assessment.md"
        )
    
    @staticmethod
    def create_final_report_task(agent: Any, all_tasks: List[Task]) -> Task:
        """
        Creates a task for generating the final comprehensive report
        """
        return Task(
            description=dedent("""
                Generate a comprehensive final security assessment report combining all findings.
                
                Report structure:
                1. Executive Summary (1-2 pages)
                   - Scope and objectives
                   - Key findings
                   - Critical risks
                   - Recommended actions
                
                2. Methodology
                   - Tools and techniques used
                   - Scope and limitations
                
                3. Asset Inventory
                   - Discovered assets summary
                   - Network topology
                   - Technology landscape
                
                4. Vulnerability Findings
                   - Critical and high severity issues
                   - Detailed technical findings
                   - Evidence and validation
                
                5. Risk Assessment
                   - Risk scoring methodology
                   - Risk matrix
                   - Business impact analysis
                
                6. Recommendations
                   - Prioritized remediation plan
                   - Quick wins
                   - Strategic improvements
                
                7. Appendices
                   - Detailed technical data
                   - Tool outputs
                   - References
                
                Make the report professional, clear, and actionable for both
                technical and executive audiences.
            """),
            expected_output=dedent("""
                A professional PDF-ready markdown report following the structure above,
                with clear sections, visual elements (tables, charts), and actionable
                recommendations. The report should be suitable for presentation to
                executive leadership and technical teams.
            """),
            agent=agent,
            context=all_tasks,
            output_file="results/final_security_assessment_report.md"
        )
