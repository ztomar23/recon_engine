import logging
from typing import Dict, List, Any
import requests

# 1. Setup professional logging config
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("HeaderAnalyzer")


class HeaderAnalyzer:
    """
    A professional, production-ready scanner to identify missing security headers
    and generate structured candidate findings for the database.
    """

    # Structured database of target security headers with metadata
    SECURITY_HEADERS: Dict[str, Dict[str, str]] = {
        "Content-Security-Policy": {
            "description": "Protects against Cross-Site Scripting (XSS) and data injection attacks.",
            "severity": "High"
        },
        "Strict-Transport-Security": {
            "description": "Forces HTTPS connections, preventing SSL stripping attacks.",
            "severity": "Medium"
        },
        "X-Frame-Options": {
            "description": "Prevents Clickjacking by controlling whether the site can be framed.",
            "severity": "Medium"
        },
        "X-Content-Type-Options": {
            "description": "Prevents MIME-sniffing vulnerabilities by enforcing declared content-types.",
            "severity": "Low"
        },
        "Referrer-Policy": {
            "description": "Controls how much referrer information is shared with external sites.",
            "severity": "Low"
        }
    }

    def __init__(self, timeout: int = 5):
        self.timeout = timeout
        # Professional User-Agent to identify requests in network logs
        self.headers = {
            "User-Agent": "ReconEngine-Scanner/1.0 (+https://github.com/ztomar23/recon_engine)"
        }

    def analyze(self, url: str) -> List[Dict[str, Any]]:
        """
        Sends an HTTP GET request and checks the returned headers against safety benchmarks.
        
        Args:
            url (str): The target URL to analyze (e.g., 'https://example.com').
            
        Returns:
            List[Dict[str, Any]]: A list of structured vulnerability dictionaries.
        """
        logger.info(f"Initiating HTTP header analysis for target: {url}")
        findings: List[Dict[str, Any]] = []

        try:
            # Outbound GET request with safety timeouts
            response = requests.get(
                url, 
                headers=self.headers, 
                timeout=self.timeout, 
                allow_redirects=True
            )
            
            response_headers = response.headers
            
            # Audit missing headers
            for header, metadata in self.SECURITY_HEADERS.items():
                if header in response_headers:
                    logger.debug(f"[{url}] Security Header '{header}' is correctly implemented.")
                else:
                    logger.warning(f"[{url}] Vulnerability Found: Missing security header '{header}'")
                    
                    # Structuring finding exactly to match the PostgreSQL 'findings' table
                    findings.append({
                        "target": url,
                        "vuln_type": "Missing Security Header",
                        "title": f"Missing HTTP {header} Header",
                        "severity": metadata["severity"],
                        "description": metadata["description"],
                        "remediation": f"Configure the web server to return the secure '{header}' response header."
                    })
            
            logger.info(f"Analysis completed for {url}. Total findings detected: {len(findings)}")
            return findings

        # Professional network exception handling
        except requests.exceptions.Timeout:
            logger.error(f"Scanning timeout exceeded ({self.timeout}s) for {url}")
        except requests.exceptions.ConnectionError:
            logger.error(f"Failed to establish a network connection to {url}")
        except requests.exceptions.RequestException as e:
            logger.error(f"An unexpected request exception occurred for {url}: {e}")
            
        return findings


# --- Local testing environment ---
if __name__ == "__main__":
    # Instantiating the class
    analyzer = HeaderAnalyzer(timeout=5)
    
    # Executing test run
    test_url = "https://example.com"
    results = analyzer.analyze(test_url)
    
    print("\n" + "="*50)
    print(f"📊 STRUCTURED SCAN RESULTS FOR {test_url}")
    print("="*50)
    for issue in results:
        print(f"[{issue['severity']}] {issue['title']}\nℹ️ Description: {issue['description']}\n🔧 Fix: {issue['remediation']}\n")