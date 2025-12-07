#!/usr/bin/env python3
"""
OWASP Top 10 Vulnerability Tester
Tests for common OWASP Top 10 vulnerabilities
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from typing import Dict, List, Set
from colorama import Fore, Style
import re
import time
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class OWASPTop10Tester:
    """Tests for OWASP Top 10 vulnerabilities"""

    # XSS payloads (safe, non-malicious)
    XSS_PAYLOADS = [
        '<script>alert("XSS")</script>',
        '<img src=x onerror=alert("XSS")>',
        '"><script>alert("XSS")</script>',
        "';alert('XSS');//",
        '<svg/onload=alert("XSS")>',
        'javascript:alert("XSS")',
        '<iframe src="javascript:alert(\'XSS\')">',
    ]

    # SQL injection payloads (safe detection only)
    SQL_PAYLOADS = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "' OR '1'='1' /*",
        "admin' --",
        "1' ORDER BY 1--+",
        "1' UNION SELECT NULL--",
        "' WAITFOR DELAY '00:00:05'--",
        "1' AND SLEEP(5)--",
    ]

    # SQL error patterns
    SQL_ERROR_PATTERNS = [
        r"SQL syntax.*MySQL",
        r"Warning.*mysql_.*",
        r"PostgreSQL.*ERROR",
        r"Warning.*pg_.*",
        r"Microsoft SQL Server",
        r"ODBC SQL Server Driver",
        r"ORA-[0-9]{5}",
        r"SQLite.*error",
        r"Microsoft Access Driver",
        r"JET Database Engine",
    ]

    def __init__(self, timeout: int = 10, max_depth: int = 2):
        self.timeout = timeout
        self.max_depth = max_depth
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.tested_urls = set()

    def analyze(self, url: str, phone_number: str = None) -> Dict:
        """Perform OWASP Top 10 vulnerability assessment"""
        results = {
            'url': url,
            'vulnerabilities': [],
            'findings': {
                'injection': [],
                'broken_auth': [],
                'sensitive_data': [],
                'xxe': [],
                'broken_access': [],
                'security_misconfig': [],
                'xss': [],
                'insecure_deserial': [],
                'known_vulns': [],
                'logging': []
            },
            'score': 100,
            'grade': 'A',
            'recommendations': []
        }

        try:
            # 1. Test for Injection vulnerabilities
            injection_results = self._test_injection(url, phone_number)
            results['findings']['injection'] = injection_results

            # 2. Test for Broken Authentication
            auth_results = self._test_broken_authentication(url)
            results['findings']['broken_auth'] = auth_results

            # 3. Test for Sensitive Data Exposure
            sensitive_data = self._test_sensitive_data_exposure(url)
            results['findings']['sensitive_data'] = sensitive_data

            # 4. Test for XML External Entities (XXE)
            xxe_results = self._test_xxe(url)
            results['findings']['xxe'] = xxe_results

            # 5. Test for Broken Access Control
            access_control = self._test_broken_access_control(url)
            results['findings']['broken_access'] = access_control

            # 6. Test for Security Misconfiguration
            misconfig = self._test_security_misconfiguration(url)
            results['findings']['security_misconfig'] = misconfig

            # 7. Test for Cross-Site Scripting (XSS)
            xss_results = self._test_xss(url, phone_number)
            results['findings']['xss'] = xss_results

            # 8. Test for Known Vulnerabilities
            known_vulns = self._test_known_vulnerabilities(url)
            results['findings']['known_vulns'] = known_vulns

            # Compile all vulnerabilities
            for category, findings in results['findings'].items():
                results['vulnerabilities'].extend(findings)

            # Calculate score
            results['score'] = self._calculate_score(results['vulnerabilities'])
            results['grade'] = self._calculate_grade(results['score'])

            # Generate recommendations
            results['recommendations'] = self._generate_recommendations(results)

        except Exception as e:
            results['error'] = f'Error during assessment: {str(e)}'

        return results

    def _test_injection(self, url: str, phone_number: str = None) -> List[Dict]:
        """Test for SQL and other injection vulnerabilities"""
        findings = []

        try:
            # Get the page and find forms
            response = self.session.get(url, timeout=self.timeout, verify=True)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')

            # Test URL parameters
            parsed = urlparse(url)
            if parsed.query:
                findings.extend(self._test_sql_injection_params(url))

            # Test forms
            for form in forms[:5]:  # Limit to first 5 forms
                form_findings = self._test_sql_injection_form(url, form, phone_number)
                findings.extend(form_findings)

        except Exception as e:
            findings.append({
                'type': 'injection',
                'severity': 'INFO',
                'description': f'Could not complete injection testing: {str(e)}'
            })

        return findings

    def _test_sql_injection_params(self, url: str) -> List[Dict]:
        """Test URL parameters for SQL injection"""
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param_name, param_values in params.items():
            original_value = param_values[0] if param_values else ''

            for payload in self.SQL_PAYLOADS[:3]:  # Test first 3 payloads
                test_params = params.copy()
                test_params[param_name] = [payload]

                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                                      parsed.params, new_query, parsed.fragment))

                try:
                    response = self.session.get(test_url, timeout=self.timeout, verify=True)

                    # Check for SQL errors
                    for pattern in self.SQL_ERROR_PATTERNS:
                        if re.search(pattern, response.text, re.IGNORECASE):
                            findings.append({
                                'type': 'injection',
                                'subtype': 'sql_injection',
                                'severity': 'CRITICAL',
                                'location': f'URL parameter: {param_name}',
                                'description': f'Possible SQL injection vulnerability detected in parameter "{param_name}"',
                                'payload': payload,
                                'evidence': 'SQL error message detected in response'
                            })
                            break

                except requests.RequestException:
                    pass

                time.sleep(0.5)  # Rate limiting

        return findings

    def _test_sql_injection_form(self, url: str, form, phone_number: str = None) -> List[Dict]:
        """Test form inputs for SQL injection"""
        findings = []

        try:
            action = form.get('action', '')
            method = form.get('method', 'get').lower()
            form_url = urljoin(url, action) if action else url

            inputs = form.find_all(['input', 'textarea', 'select'])
            if not inputs:
                return findings

            # Build form data
            form_data = {}
            for input_tag in inputs:
                input_name = input_tag.get('name')
                input_type = input_tag.get('type', 'text')

                if not input_name:
                    continue

                # Use phone number if provided and field looks like phone field
                if phone_number and any(keyword in input_name.lower() for keyword in ['phone', 'mobile', 'tel']):
                    form_data[input_name] = phone_number
                elif input_type == 'checkbox':
                    form_data[input_name] = 'on'
                elif input_type == 'radio':
                    form_data[input_name] = input_tag.get('value', 'test')
                else:
                    form_data[input_name] = 'test'

            # Test each input with SQL payloads
            for input_tag in inputs[:3]:  # Limit to first 3 inputs
                input_name = input_tag.get('name')
                if not input_name or input_tag.get('type') in ['submit', 'button', 'hidden']:
                    continue

                original_value = form_data.get(input_name, '')

                for payload in self.SQL_PAYLOADS[:2]:  # Test 2 payloads per input
                    test_data = form_data.copy()
                    test_data[input_name] = payload

                    try:
                        if method == 'post':
                            response = self.session.post(form_url, data=test_data,
                                                        timeout=self.timeout, verify=True)
                        else:
                            response = self.session.get(form_url, params=test_data,
                                                       timeout=self.timeout, verify=True)

                        # Check for SQL errors
                        for pattern in self.SQL_ERROR_PATTERNS:
                            if re.search(pattern, response.text, re.IGNORECASE):
                                findings.append({
                                    'type': 'injection',
                                    'subtype': 'sql_injection',
                                    'severity': 'CRITICAL',
                                    'location': f'Form input: {input_name}',
                                    'description': f'Possible SQL injection vulnerability in form field "{input_name}"',
                                    'payload': payload,
                                    'evidence': 'SQL error message detected in response'
                                })
                                break

                    except requests.RequestException:
                        pass

                    time.sleep(0.5)  # Rate limiting

        except Exception as e:
            pass

        return findings

    def _test_broken_authentication(self, url: str) -> List[Dict]:
        """Test for broken authentication vulnerabilities"""
        findings = []

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True)

            # Check for weak session management
            cookies = response.cookies
            for cookie in cookies:
                # Check for missing Secure flag on HTTPS
                if urlparse(url).scheme == 'https' and not cookie.secure:
                    findings.append({
                        'type': 'broken_authentication',
                        'severity': 'MEDIUM',
                        'description': f'Cookie "{cookie.name}" missing Secure flag',
                        'recommendation': 'Set Secure flag on all cookies for HTTPS sites'
                    })

                # Check for missing HttpOnly flag
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    findings.append({
                        'type': 'broken_authentication',
                        'severity': 'MEDIUM',
                        'description': f'Cookie "{cookie.name}" missing HttpOnly flag',
                        'recommendation': 'Set HttpOnly flag to prevent XSS cookie theft'
                    })

                # Check for weak session ID
                if cookie.name.lower() in ['sessionid', 'session', 'jsessionid', 'phpsessid']:
                    if len(cookie.value) < 16:
                        findings.append({
                            'type': 'broken_authentication',
                            'severity': 'HIGH',
                            'description': f'Weak session ID detected: {cookie.name}',
                            'recommendation': 'Use cryptographically strong session IDs (at least 128 bits)'
                        })

        except Exception as e:
            pass

        return findings

    def _test_sensitive_data_exposure(self, url: str) -> List[Dict]:
        """Test for sensitive data exposure"""
        findings = []

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True)
            content = response.text.lower()

            # Patterns for sensitive data
            sensitive_patterns = {
                'API Key': r'api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}',
                'Private Key': r'-----BEGIN (RSA |DSA )?PRIVATE KEY-----',
                'AWS Key': r'AKIA[0-9A-Z]{16}',
                'Password in Code': r'password\s*[:=]\s*["\'][^"\']{3,}["\']',
                'Database Connection String': r'(mysql|postgresql|mongodb):\/\/[^\s]+',
            }

            for data_type, pattern in sensitive_patterns.items():
                matches = re.findall(pattern, response.text, re.IGNORECASE)
                if matches:
                    findings.append({
                        'type': 'sensitive_data_exposure',
                        'severity': 'HIGH',
                        'description': f'Possible {data_type} exposure detected in page source',
                        'recommendation': f'Remove {data_type} from client-side code'
                    })

            # Check for mixed content (HTTP resources on HTTPS page)
            if urlparse(url).scheme == 'https':
                http_resources = re.findall(r'http://[^\s"\'<>]+', response.text)
                if http_resources:
                    findings.append({
                        'type': 'sensitive_data_exposure',
                        'severity': 'MEDIUM',
                        'description': f'Mixed content detected: {len(http_resources)} HTTP resources on HTTPS page',
                        'recommendation': 'Use HTTPS for all resources to prevent MITM attacks'
                    })

        except Exception as e:
            pass

        return findings

    def _test_xxe(self, url: str) -> List[Dict]:
        """Test for XXE vulnerabilities"""
        findings = []

        try:
            # Test if server accepts XML
            xml_payload = '<?xml version="1.0"?><test>data</test>'
            headers = {'Content-Type': 'application/xml'}

            response = self.session.post(url, data=xml_payload, headers=headers,
                                        timeout=self.timeout, verify=True)

            # If server accepts XML without error, note it as potential risk
            if response.status_code != 405:  # Method not allowed
                findings.append({
                    'type': 'xxe',
                    'severity': 'INFO',
                    'description': 'Server accepts XML input - verify XXE protection is in place',
                    'recommendation': 'Disable XML external entity processing in XML parsers'
                })

        except Exception as e:
            pass

        return findings

    def _test_broken_access_control(self, url: str) -> List[Dict]:
        """Test for broken access control"""
        findings = []

        try:
            # Test for directory listing
            parsed = urlparse(url)
            directory_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rsplit('/', 1)[0]}/"

            response = self.session.get(directory_url, timeout=self.timeout, verify=True)

            if 'Index of' in response.text or 'Directory listing' in response.text:
                findings.append({
                    'type': 'broken_access_control',
                    'severity': 'MEDIUM',
                    'description': 'Directory listing enabled',
                    'location': directory_url,
                    'recommendation': 'Disable directory listing on web server'
                })

            # Test for common admin paths
            admin_paths = [
                '/admin', '/administrator', '/admin.php', '/wp-admin',
                '/phpmyadmin', '/cpanel', '/.env', '/config.php',
                '/.git/config', '/backup', '/test'
            ]

            for path in admin_paths[:5]:  # Test first 5
                test_url = f"{parsed.scheme}://{parsed.netloc}{path}"
                try:
                    response = self.session.get(test_url, timeout=5, verify=True, allow_redirects=False)
                    if response.status_code == 200:
                        findings.append({
                            'type': 'broken_access_control',
                            'severity': 'HIGH',
                            'description': f'Sensitive path accessible: {path}',
                            'location': test_url,
                            'recommendation': 'Implement proper access controls for admin paths'
                        })
                except:
                    pass
                time.sleep(0.3)

        except Exception as e:
            pass

        return findings

    def _test_security_misconfiguration(self, url: str) -> List[Dict]:
        """Test for security misconfigurations"""
        findings = []

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True)
            headers = response.headers

            # Check for verbose error messages
            error_indicators = [
                'Fatal error', 'Warning:', 'Notice:', 'Parse error',
                'Stack trace', 'Exception', 'Traceback'
            ]

            for indicator in error_indicators:
                if indicator in response.text:
                    findings.append({
                        'type': 'security_misconfiguration',
                        'severity': 'MEDIUM',
                        'description': f'Verbose error messages detected: {indicator}',
                        'recommendation': 'Disable detailed error messages in production'
                    })
                    break

            # Check for default pages
            if any(keyword in response.text.lower() for keyword in ['welcome to', 'default page', 'it works']):
                findings.append({
                    'type': 'security_misconfiguration',
                    'severity': 'LOW',
                    'description': 'Default server page detected',
                    'recommendation': 'Remove or customize default server pages'
                })

        except Exception as e:
            pass

        return findings

    def _test_xss(self, url: str, phone_number: str = None) -> List[Dict]:
        """Test for Cross-Site Scripting vulnerabilities"""
        findings = []

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')

            # Test reflected XSS in URL parameters
            parsed = urlparse(url)
            if parsed.query:
                params = parse_qs(parsed.query)
                for param_name in list(params.keys())[:3]:  # Test first 3 params
                    for payload in self.XSS_PAYLOADS[:2]:  # Test 2 payloads
                        test_params = params.copy()
                        test_params[param_name] = [payload]
                        new_query = urlencode(test_params, doseq=True)
                        test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                                              parsed.params, new_query, parsed.fragment))

                        try:
                            response = self.session.get(test_url, timeout=self.timeout, verify=True)
                            if payload in response.text:
                                findings.append({
                                    'type': 'xss',
                                    'subtype': 'reflected_xss',
                                    'severity': 'HIGH',
                                    'location': f'URL parameter: {param_name}',
                                    'description': f'Possible reflected XSS in parameter "{param_name}"',
                                    'payload': payload,
                                    'recommendation': 'Implement output encoding and input validation'
                                })
                        except:
                            pass
                        time.sleep(0.5)

        except Exception as e:
            pass

        return findings

    def _test_known_vulnerabilities(self, url: str) -> List[Dict]:
        """Test for known vulnerabilities and outdated components"""
        findings = []

        try:
            response = self.session.get(url, timeout=self.timeout, verify=True)
            headers = response.headers

            # Check for outdated server versions
            server = headers.get('Server', '')
            if server:
                # Look for version numbers
                version_match = re.search(r'/([\d.]+)', server)
                if version_match:
                    findings.append({
                        'type': 'known_vulnerabilities',
                        'severity': 'INFO',
                        'description': f'Server version disclosed: {server}',
                        'recommendation': 'Remove version information from Server header'
                    })

            # Check for common vulnerable frameworks in page source
            vulnerable_patterns = {
                'jQuery': r'jquery[/-]([\d.]+)',
                'Bootstrap': r'bootstrap[/-]([\d.]+)',
                'Angular': r'angular[/-]([\d.]+)',
            }

            for framework, pattern in vulnerable_patterns.items():
                matches = re.findall(pattern, response.text, re.IGNORECASE)
                if matches:
                    findings.append({
                        'type': 'known_vulnerabilities',
                        'severity': 'INFO',
                        'description': f'{framework} version detected: {matches[0]}',
                        'recommendation': f'Verify {framework} is up to date and not vulnerable'
                    })

        except Exception as e:
            pass

        return findings

    def _calculate_score(self, vulnerabilities: List[Dict]) -> int:
        """Calculate security score based on vulnerabilities"""
        score = 100

        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'INFO')
            if severity == 'CRITICAL':
                score -= 25
            elif severity == 'HIGH':
                score -= 15
            elif severity == 'MEDIUM':
                score -= 8
            elif severity == 'LOW':
                score -= 3
            elif severity == 'INFO':
                score -= 1

        return max(0, score)

    def _calculate_grade(self, score: int) -> str:
        """Calculate letter grade"""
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
        """Generate prioritized recommendations"""
        recommendations = []

        # Group by severity
        critical = [v for v in results['vulnerabilities'] if v.get('severity') == 'CRITICAL']
        high = [v for v in results['vulnerabilities'] if v.get('severity') == 'HIGH']
        medium = [v for v in results['vulnerabilities'] if v.get('severity') == 'MEDIUM']

        if critical:
            recommendations.append(f"[CRITICAL] Address {len(critical)} critical vulnerabilities immediately")
        if high:
            recommendations.append(f"[HIGH] Fix {len(high)} high-severity vulnerabilities")
        if medium:
            recommendations.append(f"[MEDIUM] Remediate {len(medium)} medium-severity issues")

        # Specific recommendations
        for vuln in critical + high[:5]:  # Top critical and high issues
            if 'recommendation' in vuln:
                recommendations.append(f"  • {vuln['recommendation']}")

        return recommendations

    def print_results(self, results: Dict):
        """Print OWASP assessment results"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}OWASP Top 10 Vulnerability Assessment{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"URL: {results['url']}")

        if 'error' in results:
            print(f"{Fore.RED}Error: {results['error']}{Style.RESET_ALL}")
            return

        # Overall score
        grade_color = Fore.GREEN if results['grade'] in ['A', 'B'] else Fore.YELLOW if results['grade'] == 'C' else Fore.RED
        print(f"\nSecurity Score: {grade_color}{results['score']}/100 (Grade: {results['grade']}){Style.RESET_ALL}")

        # Vulnerability summary
        print(f"\nTotal Vulnerabilities Found: {len(results['vulnerabilities'])}")

        # Group by severity
        severity_counts = {}
        for vuln in results['vulnerabilities']:
            severity = vuln.get('severity', 'INFO')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        if severity_counts:
            print("\nSeverity Breakdown:")
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                if severity in severity_counts:
                    color = Fore.RED if severity in ['CRITICAL', 'HIGH'] else Fore.YELLOW if severity == 'MEDIUM' else Fore.CYAN
                    print(f"  {color}{severity}: {severity_counts[severity]}{Style.RESET_ALL}")

        # Detailed findings
        if results['vulnerabilities']:
            print(f"\n{Fore.CYAN}Detailed Findings:{Style.RESET_ALL}")
            for i, vuln in enumerate(results['vulnerabilities'][:20], 1):  # Show top 20
                severity_color = Fore.RED if vuln.get('severity') in ['CRITICAL', 'HIGH'] else Fore.YELLOW
                print(f"\n  {i}. {severity_color}[{vuln.get('severity', 'INFO')}]{Style.RESET_ALL} "
                      f"{vuln.get('type', 'Unknown').upper()}")
                print(f"     Description: {vuln.get('description', 'N/A')}")
                if 'location' in vuln:
                    print(f"     Location: {vuln['location']}")
                if 'recommendation' in vuln:
                    print(f"     Recommendation: {vuln['recommendation']}")

        # Recommendations
        if results['recommendations']:
            print(f"\n{Fore.CYAN}Top Recommendations:{Style.RESET_ALL}")
            for i, rec in enumerate(results['recommendations'][:10], 1):
                print(f"  {i}. {rec}")


def main():
    """Test OWASP Top 10 tester"""
    tester = OWASPTop10Tester()

    test_urls = [
        'https://ecom.bupa.com.sa/en/sme-landing',
        'https://ecom.bupa.com.sa/ar/sme-landing'
    ]

    for url in test_urls:
        results = tester.analyze(url, phone_number='7023389450')
        tester.print_results(results)


if __name__ == '__main__':
    main()
