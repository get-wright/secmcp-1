import argparse
import logging
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import Optional

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv
from src.crews.security_crew import SecurityCrew, SecurityCrewBuilder

# Load environment variables
load_dotenv()

# Configure logging
def setup_logging(log_level: str = "INFO", log_file: Optional[str] = None):
    """
    Configure logging for the application
    """
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    handlers = [logging.StreamHandler(sys.stdout)]
    
    if log_file:
        file_handler = logging.FileHandler(log_file)
        handlers.append(file_handler)
    
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format=log_format,
        handlers=handlers
    )
    
    # Set specific loggers
    logging.getLogger("crewai").setLevel(logging.INFO)
    logging.getLogger("mcp").setLevel(logging.INFO)
    
    return logging.getLogger(__name__)


def validate_domain(domain: str) -> bool:
    """
    Basic domain validation
    """
    import re
    
    # Basic domain pattern
    domain_pattern = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
    )
    
    return bool(domain_pattern.match(domain))


def print_banner():
    """
    Print application banner
    """
    banner = """
    ╔══════════════════════════════════════════════════════════╗
    ║               REDMIND - AI-Powered Scanner               ║
    ╠══════════════════════════════════════════════════════════╣
    ╚══════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_results_summary(result: dict):
    """
    Print a formatted summary of scan results
    """
    print("\n" + "="*60)
    print("SCAN COMPLETE")
    print("="*60)
    
    if result.get("status") == "success":
        print(f"✓ Domain: {result.get('domain')}")
        print(f"✓ Scan Type: {result.get('scan_type')}")
        print(f"✓ Tasks Completed: {result.get('tasks_completed')}")
        print(f"✓ Results Directory: {result.get('results_directory')}")
        print("\nKey Findings:")
        print("-"*40)
        
        # Parse summary if available
        summary = result.get('summary', '')
        if summary:
            # Extract key metrics from summary (this would be enhanced based on actual output format)
            lines = summary.split('\n')[:5]  # First 5 lines of summary
            for line in lines:
                if line.strip():
                    print(f"  • {line.strip()}")
        
        print("\nNext Steps:")
        print("  1. Review the final report in the results directory")
        print("  2. Prioritize critical and high severity findings")
        print("  3. Implement recommended remediations")
        print("  4. Schedule follow-up verification scans")
        
    else:
        print(f"✗ Scan failed with error: {result.get('error')}")
        print(f"  Check logs for more details")
    
    print("="*60)


def main():
    """
    Main execution function
    """
    parser = argparse.ArgumentParser(
        description="Security Reconnaissance Crew - AI-Powered Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s example.com                     # Standard scan
  %(prog)s example.com --quick             # Quick reconnaissance only
  %(prog)s example.com --deep              # Comprehensive deep scan
  %(prog)s example.com --priority critical # Focus on critical vulnerabilities
  %(prog)s example.com --no-mcp            # Run without MCP servers
        """
    )
    
    # Required arguments
    parser.add_argument(
        "domain",
        help="Target domain to scan (e.g., example.com)"
    )
    
    # Scan type options
    scan_group = parser.add_mutually_exclusive_group()
    scan_group.add_argument(
        "--quick",
        action="store_true",
        help="Run quick reconnaissance scan (no MCP, basic tools only)"
    )
    scan_group.add_argument(
        "--standard",
        action="store_true",
        help="Run standard security assessment (default)"
    )
    scan_group.add_argument(
        "--deep",
        action="store_true",
        help="Run comprehensive deep scan (all tools and checks)"
    )
    scan_group.add_argument(
        "--compliance",
        action="store_true",
        help="Run compliance-focused assessment"
    )
    
    # Scan configuration
    parser.add_argument(
        "--priority",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Vulnerability scanning priority level (default: high)"
    )
    parser.add_argument(
        "--no-mcp",
        action="store_true",
        help="Disable MCP server integration, use only custom tools"
    )
    
    # Output options
    parser.add_argument(
        "--output-dir",
        help="Custom output directory for results"
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="Set logging level (default: INFO)"
    )
    parser.add_argument(
        "--log-file",
        help="Log to file in addition to console"
    )
    
    # Safety options
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Skip confirmation prompt"
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=10,
        help="Maximum requests per minute (default: 10)"
    )
    
    args = parser.parse_args()
    
    # Setup logging
    logger = setup_logging(args.log_level, args.log_file)
    
    # Print banner
    print_banner()
    
    # Validate domain
    if not validate_domain(args.domain):
        logger.error(f"Invalid domain format: {args.domain}")
        sys.exit(1)
    
    # Safety confirmation
    if not args.confirm:
        print(f"\n⚠️  WARNING: You are about to scan {args.domain}")
        print("   Ensure you have permission to test this domain.")
        confirm = input("\nDo you have authorization to scan this domain? (yes/no): ")
        if confirm.lower() not in ['yes', 'y']:
            print("Scan cancelled.")
            sys.exit(0)
    
    # Determine scan type
    if args.quick:
        logger.info("Running QUICK reconnaissance scan")
        crew = SecurityCrewBuilder.create_quick_scan_crew(args.domain)
    elif args.deep:
        logger.info("Running DEEP comprehensive scan")
        crew = SecurityCrewBuilder.create_deep_scan_crew(args.domain)
    elif args.compliance:
        logger.info("Running COMPLIANCE-focused scan")
        crew = SecurityCrewBuilder.create_compliance_crew(args.domain)
    else:
        logger.info("Running STANDARD security assessment")
        crew = SecurityCrewBuilder.create_standard_scan_crew(args.domain)
    
    # Override MCP setting if specified
    if args.no_mcp:
        crew.enable_mcp = False
        logger.info("MCP integration disabled")
    
    # Set custom output directory if specified
    if args.output_dir:
        crew.results_dir = Path(args.output_dir)
        crew.results_dir.mkdir(parents=True, exist_ok=True)
    
    # Execute the scan
    try:
        print(f"\n🚀 Starting scan of {args.domain}...")
        print(f"   Scan type: {crew.scan_type}")
        print(f"   Priority: {crew.priority}")
        print(f"   MCP enabled: {crew.enable_mcp}")
        print(f"   Results will be saved to: {crew.results_dir}\n")
        
        # Run the crew
        result = crew.run()
        
        # Print results summary
        print_results_summary(result)
        
        # Exit with appropriate code
        if result.get("status") == "success":
            sys.exit(0)
        else:
            sys.exit(1)
            
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        print("\n\n❌ Scan cancelled by user")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Unexpected error: {e}", exc_info=True)
        print(f"\n❌ Scan failed with error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()


# Alternative: Interactive Mode
def interactive_mode():
    """
    Interactive mode for guided scanning (optional feature)
    """
    print_banner()
    print("\nWelcome to Interactive Mode\n")
    
    # Get domain
    domain = input("Enter the domain to scan: ").strip()
    while not validate_domain(domain):
        print("Invalid domain format. Please try again.")
        domain = input("Enter the domain to scan: ").strip()
    
    # Get scan type
    print("\nSelect scan type:")
    print("  1. Quick Reconnaissance")
    print("  2. Standard Assessment")
    print("  3. Deep Comprehensive Scan")
    print("  4. Compliance Check")
    
    scan_choice = input("\nEnter choice (1-4): ").strip()
    scan_types = {
        "1": "quick",
        "2": "standard", 
        "3": "deep",
        "4": "compliance"
    }
    scan_type = scan_types.get(scan_choice, "standard")
    
    # Get priority
    print("\nSelect vulnerability priority:")
    print("  1. Low")
    print("  2. Medium")
    print("  3. High")
    print("  4. Critical")
    
    priority_choice = input("\nEnter choice (1-4): ").strip()
    priorities = {
        "1": "low",
        "2": "medium",
        "3": "high",
        "4": "critical"
    }
    priority = priorities.get(priority_choice, "high")
    
    # Confirmation
    print(f"\n📋 Scan Configuration:")
    print(f"   Domain: {domain}")
    print(f"   Type: {scan_type}")
    print(f"   Priority: {priority}")
    
    confirm = input("\nProceed with scan? (yes/no): ")
    if confirm.lower() in ['yes', 'y']:
        # Create and run crew
        if scan_type == "quick":
            crew = SecurityCrewBuilder.create_quick_scan_crew(domain)
        elif scan_type == "deep":
            crew = SecurityCrewBuilder.create_deep_scan_crew(domain)
        elif scan_type == "compliance":
            crew = SecurityCrewBuilder.create_compliance_crew(domain)
        else:
            crew = SecurityCrewBuilder.create_standard_scan_crew(domain)
        
        crew.priority = priority
        result = crew.run()
        print_results_summary(result)
    else:
        print("Scan cancelled.")


# Uncomment to enable interactive mode
# if __name__ == "__main__":
#     import sys
#     if len(sys.argv) == 1:
#         interactive_mode()
#     else:
#         main()
