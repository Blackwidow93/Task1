#!/usr/bin/env python3
"""
Security Headers Analyzer
Checks for presence and configuration of security-related HTTP headers
"""

import requests
from typing import Dict, List, Tuple
from colorama import Fore, Style
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class SecurityHeadersAnalyzer:
    """Analyzes HTTP security headers"""

    # Security headers that should be present
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'recommended': 'max-age=31536000; includeSubDomains; preload',
            'description': 'Enforces HTTPS connections',
            'severity': 'HIGH'
        },
        'X-Frame-Options': {
            'recommended': 'DENY or SAMEORIGIN',
            'description': 'Prevents clickjacking attacks',
            'severity': 'MEDIUM'
        },
        'X-Content-Type-Options': {
            'recommended': 'nosniff',
            'description': 'Prevents MIME-sniffing attacks',
            'severity': 'MEDIUM'
        },
        'Content-Security-Policy': {
            'recommended': 'Strict CSP policy',
            'description': 'Prevents XSS and data injection attacks',
            'severity': 'HIGH'
        },
        'X-XSS-Protection': {
            'recommended': '1; mode=block',
            'description': 'Enables XSS filter (legacy browsers)',
            'severity': 'LOW'
        },
        'Referrer-Policy': {
            'recommended': 'no-referrer or strict-origin-when-cross-origin',
            'description': 'Controls referrer information',
            'severity': 'LOW'
        },
        'Permissions-Policy': {
            'recommended': 'Restrictive policy',
            'description': 'Controls browser features and APIs',
            'severity': 'MEDIUM'
        }
    }

    # Headers that should NOT be present (information disclosure)
    DANGEROUS_HEADERS = [
        'Server',
        'X-Powered-By',
        'X-AspNet-Version',
        'X-AspNetMvc-Version'
    ]

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

    def analyze(self, url: str) -> Dict:
        """Analyze security headers for a given URL"""
        results = {
            'url': url,
            'missing_headers': [],
            'present_headers': [],
            'information_disclosure': [],
            'recommendations': [],
            'score': 0,
            'grade': 'F',
            'details': {}
        }

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True, allow_redirects=True)
            headers = response.headers

            # Check for security headers
            for header, config in self.SECURITY_HEADERS.items():
                if header in headers:
                    results['present_headers'].append({
                        'header': header,
                        'value': headers[header],
                        'severity': config['severity'],
                        'description': config['description']
                    })
                    results['details'][header] = {
                        'present': True,
                        'value': headers[header],
                        'recommended': config['recommended']
                    }
                    # Add points based on severity
                    if config['severity'] == 'HIGH':
                        results['score'] += 20
                    elif config['severity'] == 'MEDIUM':
                        results['score'] += 10
                    else:
                        results['score'] += 5
                else:
                    results['missing_headers'].append({
                        'header': header,
                        'severity': config['severity'],
                        'description': config['description'],
                        'recommended': config['recommended']
                    })
                    results['details'][header] = {
                        'present': False,
                        'recommended': config['recommended']
                    }

            # Check for information disclosure headers
            for header in self.DANGEROUS_HEADERS:
                if header in headers:
                    results['information_disclosure'].append({
                        'header': header,
                        'value': headers[header]
                    })
                    results['score'] -= 5  # Penalty for info disclosure

            # Calculate grade
            results['grade'] = self._calculate_grade(results['score'])

            # Generate recommendations
            results['recommendations'] = self._generate_recommendations(results)

        except requests.exceptions.SSLError as e:
            results['error'] = f'SSL Error: {str(e)}'
        except requests.exceptions.RequestException as e:
            results['error'] = f'Request Error: {str(e)}'
        except Exception as e:
            results['error'] = f'Unexpected Error: {str(e)}'

        return results

    def _calculate_grade(self, score: int) -> str:
        """Calculate letter grade based on score"""
        if score >= 90:
            return 'A'
        elif score >= 80:
            return 'B'
        elif score >= 70:
            return 'C'
        elif score >= 60:
            return 'D'
        else:
            return 'F'

    def _generate_recommendations(self, results: Dict) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []

        # Missing headers recommendations
        for missing in results['missing_headers']:
            if missing['severity'] == 'HIGH':
                recommendations.append(
                    f"[CRITICAL] Add {missing['header']}: {missing['recommended']} - {missing['description']}"
                )
            elif missing['severity'] == 'MEDIUM':
                recommendations.append(
                    f"[HIGH] Add {missing['header']}: {missing['recommended']} - {missing['description']}"
                )
            else:
                recommendations.append(
                    f"[MEDIUM] Add {missing['header']}: {missing['recommended']} - {missing['description']}"
                )

        # Information disclosure recommendations
        for disclosure in results['information_disclosure']:
            recommendations.append(
                f"[MEDIUM] Remove {disclosure['header']} header (currently: {disclosure['value']}) to prevent information disclosure"
            )

        return recommendations

    def print_results(self, results: Dict):
        """Print analysis results in a formatted way"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Security Headers Analysis{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"URL: {results['url']}")

        if 'error' in results:
            print(f"{Fore.RED}Error: {results['error']}{Style.RESET_ALL}")
            return

        # Overall score
        grade_color = Fore.GREEN if results['grade'] in ['A', 'B'] else Fore.YELLOW if results['grade'] == 'C' else Fore.RED
        print(f"\nOverall Score: {grade_color}{results['score']}/100 (Grade: {results['grade']}){Style.RESET_ALL}")

        # Present headers
        if results['present_headers']:
            print(f"\n{Fore.GREEN}✓ Present Security Headers:{Style.RESET_ALL}")
            for header in results['present_headers']:
                print(f"  • {header['header']}: {header['value'][:80]}...")

        # Missing headers
        if results['missing_headers']:
            print(f"\n{Fore.RED}✗ Missing Security Headers:{Style.RESET_ALL}")
            for header in results['missing_headers']:
                severity_color = Fore.RED if header['severity'] == 'HIGH' else Fore.YELLOW
                print(f"  • {severity_color}[{header['severity']}]{Style.RESET_ALL} {header['header']}")
                print(f"    Recommended: {header['recommended']}")

        # Information disclosure
        if results['information_disclosure']:
            print(f"\n{Fore.YELLOW}⚠ Information Disclosure Headers:{Style.RESET_ALL}")
            for disclosure in results['information_disclosure']:
                print(f"  • {disclosure['header']}: {disclosure['value']}")

        # Recommendations
        if results['recommendations']:
            print(f"\n{Fore.CYAN}Recommendations:{Style.RESET_ALL}")
            for i, rec in enumerate(results['recommendations'], 1):
                print(f"  {i}. {rec}")


def main():
    """Test the security headers analyzer"""
    analyzer = SecurityHeadersAnalyzer()

    test_urls = [
        'https://ecom.bupa.com.sa/en/sme-landing',
        'https://ecom.bupa.com.sa/ar/sme-landing'
    ]

    for url in test_urls:
        results = analyzer.analyze(url)
        analyzer.print_results(results)


if __name__ == '__main__':
    main()
