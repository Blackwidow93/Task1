#!/usr/bin/env python3
"""
Authentication and Session Security Analyzer
Analyzes authentication mechanisms and session management security
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
from typing import Dict, List
from colorama import Fore, Style
import re
import hashlib
import time
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class AuthSessionAnalyzer:
    """Analyzes authentication and session security"""

    COMMON_LOGIN_PATHS = [
        '/login', '/signin', '/sign-in', '/auth', '/authenticate',
        '/user/login', '/account/login', '/admin/login',
        '/wp-login.php', '/admin', '/portal/login'
    ]

    WEAK_PASSWORDS = [
        'password', '123456', '12345678', 'admin', 'test',
        'Password123', 'admin123', 'user123'
    ]

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

    def analyze(self, url: str, phone_number: str = None) -> Dict:
        """Analyze authentication and session security"""
        results = {
            'url': url,
            'authentication': {
                'login_forms_found': 0,
                'login_endpoints': [],
                'issues': []
            },
            'session_management': {
                'cookies': [],
                'issues': []
            },
            'vulnerabilities': [],
            'score': 100,
            'grade': 'A',
            'recommendations': []
        }

        try:
            # Analyze the main page
            response = self.session.get(url, timeout=self.timeout, verify=True)

            # 1. Analyze authentication mechanisms
            auth_results = self._analyze_authentication(url, response, phone_number)
            results['authentication'] = auth_results

            # 2. Analyze session management
            session_results = self._analyze_session_management(url, response)
            results['session_management'] = session_results

            # 3. Test for common authentication issues
            common_issues = self._test_common_auth_issues(url, response)
            results['authentication']['issues'].extend(common_issues)

            # Compile all vulnerabilities
            results['vulnerabilities'] = (
                results['authentication']['issues'] +
                results['session_management']['issues']
            )

            # Calculate score
            results['score'] = self._calculate_score(results['vulnerabilities'])
            results['grade'] = self._calculate_grade(results['score'])

            # Generate recommendations
            results['recommendations'] = self._generate_recommendations(results)

        except Exception as e:
            results['error'] = f'Error during analysis: {str(e)}'

        return results

    def _analyze_authentication(self, url: str, response, phone_number: str = None) -> Dict:
        """Analyze authentication mechanisms"""
        auth_info = {
            'login_forms_found': 0,
            'login_endpoints': [],
            'issues': [],
            'password_fields': [],
            'username_fields': []
        }

        try:
            soup = BeautifulSoup(response.text, 'html.parser')

            # Find login forms
            forms = soup.find_all('form')
            for form in forms:
                # Check if it's a login form
                inputs = form.find_all('input')
                has_password = any(inp.get('type') == 'password' for inp in inputs)
                has_username = any(
                    inp.get('type') in ['text', 'email', 'tel'] and
                    any(keyword in inp.get('name', '').lower()
                        for keyword in ['user', 'email', 'login', 'phone', 'mobile'])
                    for inp in inputs
                )

                if has_password:
                    auth_info['login_forms_found'] += 1
                    action = form.get('action', '')
                    form_url = urljoin(url, action) if action else url
                    auth_info['login_endpoints'].append(form_url)

                    # Analyze login form security
                    issues = self._analyze_login_form(url, form, phone_number)
                    auth_info['issues'].extend(issues)

            # Look for common login endpoints
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"

            for path in self.COMMON_LOGIN_PATHS[:5]:  # Test first 5
                test_url = base_url + path
                if test_url not in auth_info['login_endpoints']:
                    try:
                        resp = self.session.get(test_url, timeout=5, verify=True, allow_redirects=False)
                        if resp.status_code == 200:
                            auth_info['login_endpoints'].append(test_url)
                    except:
                        pass
                    time.sleep(0.3)

        except Exception as e:
            pass

        return auth_info

    def _analyze_login_form(self, url: str, form, phone_number: str = None) -> List[Dict]:
        """Analyze a specific login form for security issues"""
        issues = []

        try:
            action = form.get('action', '')
            method = form.get('method', 'get').lower()
            form_url = urljoin(url, action) if action else url
            parsed = urlparse(form_url)

            # Check if login form uses GET method
            if method == 'get':
                issues.append({
                    'type': 'authentication',
                    'subtype': 'insecure_method',
                    'severity': 'HIGH',
                    'description': 'Login form uses GET method instead of POST',
                    'location': form_url,
                    'recommendation': 'Use POST method for login forms to prevent credentials in URL'
                })

            # Check if login form is submitted over HTTP
            if parsed.scheme == 'http':
                issues.append({
                    'type': 'authentication',
                    'subtype': 'insecure_transport',
                    'severity': 'CRITICAL',
                    'description': 'Login form submits credentials over unencrypted HTTP',
                    'location': form_url,
                    'recommendation': 'Use HTTPS for all authentication endpoints'
                })

            # Check for autocomplete on password fields
            password_fields = form.find_all('input', {'type': 'password'})
            for pwd_field in password_fields:
                if pwd_field.get('autocomplete') == 'on':
                    issues.append({
                        'type': 'authentication',
                        'subtype': 'autocomplete_enabled',
                        'severity': 'LOW',
                        'description': 'Password field has autocomplete enabled',
                        'recommendation': 'Disable autocomplete on sensitive fields'
                    })

            # Check for password visibility toggle
            # (This is actually a feature, but note it for awareness)

            # Test for account enumeration
            enum_issue = self._test_account_enumeration(form_url, form, phone_number)
            if enum_issue:
                issues.append(enum_issue)

            # Test for weak password policy
            pwd_policy_issue = self._test_password_policy(form_url, form)
            if pwd_policy_issue:
                issues.append(pwd_policy_issue)

        except Exception as e:
            pass

        return issues

    def _test_account_enumeration(self, form_url: str, form, phone_number: str = None) -> Dict:
        """Test for account enumeration vulnerability"""
        try:
            method = form.get('method', 'post').lower()
            inputs = form.find_all('input')

            # Build form data
            form_data = {}
            username_field = None
            password_field = None

            for inp in inputs:
                name = inp.get('name')
                if not name:
                    continue

                input_type = inp.get('type', 'text')

                if input_type == 'password':
                    password_field = name
                    form_data[name] = 'InvalidPassword123!'
                elif any(keyword in name.lower() for keyword in ['user', 'email', 'login', 'phone', 'mobile']):
                    username_field = name
                    form_data[name] = 'nonexistentuser@test.com'
                else:
                    form_data[name] = inp.get('value', '')

            if not username_field or not password_field:
                return None

            # Test with invalid credentials
            if method == 'post':
                resp1 = self.session.post(form_url, data=form_data, timeout=self.timeout,
                                         verify=True, allow_redirects=False)
            else:
                resp1 = self.session.get(form_url, params=form_data, timeout=self.timeout,
                                        verify=True, allow_redirects=False)

            # Test with potentially valid username but invalid password
            if phone_number:
                form_data[username_field] = phone_number
            else:
                form_data[username_field] = 'admin'

            if method == 'post':
                resp2 = self.session.post(form_url, data=form_data, timeout=self.timeout,
                                         verify=True, allow_redirects=False)
            else:
                resp2 = self.session.get(form_url, params=form_data, timeout=self.timeout,
                                        verify=True, allow_redirects=False)

            # Check for different responses (potential enumeration)
            if (resp1.status_code != resp2.status_code or
                len(resp1.text) != len(resp2.text) or
                resp1.text != resp2.text):

                return {
                    'type': 'authentication',
                    'subtype': 'account_enumeration',
                    'severity': 'MEDIUM',
                    'description': 'Login form may be vulnerable to username enumeration',
                    'location': form_url,
                    'recommendation': 'Use generic error messages for both invalid username and password'
                }

        except Exception as e:
            pass

        return None

    def _test_password_policy(self, form_url: str, form) -> Dict:
        """Test password policy strength"""
        try:
            # This is a passive test - check for password requirements in the page
            soup = BeautifulSoup(str(form), 'html.parser')
            text = soup.get_text().lower()

            # Look for password requirements
            has_min_length = any(word in text for word in ['8 characters', 'minimum length'])
            has_complexity = any(word in text for word in ['uppercase', 'lowercase', 'number', 'special character'])

            if not has_min_length and not has_complexity:
                return {
                    'type': 'authentication',
                    'subtype': 'weak_password_policy',
                    'severity': 'MEDIUM',
                    'description': 'No visible password complexity requirements',
                    'recommendation': 'Implement strong password policy (min 8 chars, complexity requirements)'
                }

        except Exception:
            pass

        return None

    def _analyze_session_management(self, url: str, response) -> Dict:
        """Analyze session management security"""
        session_info = {
            'cookies': [],
            'issues': []
        }

        try:
            cookies = response.cookies

            for cookie in cookies:
                cookie_data = {
                    'name': cookie.name,
                    'value': cookie.value[:20] + '...' if len(cookie.value) > 20 else cookie.value,
                    'domain': cookie.domain,
                    'path': cookie.path,
                    'secure': cookie.secure,
                    'httponly': cookie.has_nonstandard_attr('HttpOnly'),
                    'samesite': cookie.get_nonstandard_attr('SameSite'),
                    'expires': cookie.expires
                }
                session_info['cookies'].append(cookie_data)

                # Check for security issues
                parsed = urlparse(url)

                # Missing Secure flag on HTTPS
                if parsed.scheme == 'https' and not cookie.secure:
                    session_info['issues'].append({
                        'type': 'session_management',
                        'subtype': 'insecure_cookie',
                        'severity': 'HIGH',
                        'description': f'Cookie "{cookie.name}" missing Secure flag on HTTPS site',
                        'recommendation': 'Set Secure flag on all cookies for HTTPS sites'
                    })

                # Missing HttpOnly flag
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    session_info['issues'].append({
                        'type': 'session_management',
                        'subtype': 'missing_httponly',
                        'severity': 'MEDIUM',
                        'description': f'Cookie "{cookie.name}" missing HttpOnly flag',
                        'recommendation': 'Set HttpOnly flag to prevent XSS-based cookie theft'
                    })

                # Missing SameSite attribute
                if not cookie.get_nonstandard_attr('SameSite'):
                    session_info['issues'].append({
                        'type': 'session_management',
                        'subtype': 'missing_samesite',
                        'severity': 'MEDIUM',
                        'description': f'Cookie "{cookie.name}" missing SameSite attribute',
                        'recommendation': 'Set SameSite=Strict or Lax to prevent CSRF attacks'
                    })

                # Session ID in cookie name check
                if cookie.name.lower() in ['sessionid', 'session', 'jsessionid', 'phpsessid', 'aspsessionid']:
                    # Check session ID entropy
                    if len(cookie.value) < 16:
                        session_info['issues'].append({
                            'type': 'session_management',
                            'subtype': 'weak_session_id',
                            'severity': 'HIGH',
                            'description': f'Session ID appears weak (length: {len(cookie.value)})',
                            'recommendation': 'Use cryptographically strong session IDs (minimum 128 bits)'
                        })

                    # Check if session ID looks predictable
                    if cookie.value.isdigit() or cookie.value.isalpha():
                        session_info['issues'].append({
                            'type': 'session_management',
                            'subtype': 'predictable_session_id',
                            'severity': 'CRITICAL',
                            'description': 'Session ID appears predictable',
                            'recommendation': 'Use cryptographically random session IDs'
                        })

        except Exception as e:
            pass

        return session_info

    def _test_common_auth_issues(self, url: str, response) -> List[Dict]:
        """Test for common authentication issues"""
        issues = []

        try:
            # Check for default credentials hint in page
            if any(keyword in response.text.lower() for keyword in ['default password', 'admin/admin', 'change default']):
                issues.append({
                    'type': 'authentication',
                    'subtype': 'default_credentials',
                    'severity': 'INFO',
                    'description': 'Page mentions default credentials',
                    'recommendation': 'Ensure all default credentials are changed'
                })

            # Check for password reset functionality
            soup = BeautifulSoup(response.text, 'html.parser')
            forgot_password_links = soup.find_all('a', href=re.compile(r'(forgot|reset|recover).*password', re.I))

            if forgot_password_links:
                # Note: This is informational, not necessarily a vulnerability
                issues.append({
                    'type': 'authentication',
                    'subtype': 'password_reset',
                    'severity': 'INFO',
                    'description': 'Password reset functionality detected - ensure it\'s secure',
                    'recommendation': 'Verify password reset uses secure tokens and email verification'
                })

            # Check for "Remember Me" functionality
            remember_me = soup.find_all('input', {'type': 'checkbox', 'name': re.compile(r'remember', re.I)})
            if remember_me:
                issues.append({
                    'type': 'authentication',
                    'subtype': 'remember_me',
                    'severity': 'INFO',
                    'description': '"Remember Me" functionality detected',
                    'recommendation': 'Ensure "Remember Me" uses secure long-lived tokens, not credentials'
                })

        except Exception as e:
            pass

        return issues

    def _calculate_score(self, vulnerabilities: List[Dict]) -> int:
        """Calculate security score"""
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

        # Count by severity
        severity_counts = {}
        for vuln in results['vulnerabilities']:
            severity = vuln.get('severity', 'INFO')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        # High-priority recommendations
        if severity_counts.get('CRITICAL', 0) > 0:
            recommendations.append(f"[CRITICAL] Fix {severity_counts['CRITICAL']} critical authentication/session issues immediately")

        if severity_counts.get('HIGH', 0) > 0:
            recommendations.append(f"[HIGH] Address {severity_counts['HIGH']} high-severity authentication/session issues")

        # Specific recommendations
        for vuln in results['vulnerabilities'][:10]:
            if 'recommendation' in vuln:
                recommendations.append(f"  • {vuln['recommendation']}")

        # General best practices
        recommendations.extend([
            "[BEST PRACTICE] Implement multi-factor authentication (MFA)",
            "[BEST PRACTICE] Use secure session timeout (15-30 minutes of inactivity)",
            "[BEST PRACTICE] Implement account lockout after failed login attempts",
            "[BEST PRACTICE] Log all authentication events for monitoring",
            "[BEST PRACTICE] Use bcrypt, scrypt, or Argon2 for password hashing"
        ])

        return recommendations[:15]  # Top 15

    def print_results(self, results: Dict):
        """Print authentication and session analysis results"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Authentication & Session Security Analysis{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"URL: {results['url']}")

        if 'error' in results:
            print(f"{Fore.RED}Error: {results['error']}{Style.RESET_ALL}")
            return

        # Overall score
        grade_color = Fore.GREEN if results['grade'] in ['A', 'B'] else Fore.YELLOW if results['grade'] == 'C' else Fore.RED
        print(f"\nSecurity Score: {grade_color}{results['score']}/100 (Grade: {results['grade']}){Style.RESET_ALL}")

        # Authentication info
        auth = results['authentication']
        print(f"\n{Fore.CYAN}Authentication Analysis:{Style.RESET_ALL}")
        print(f"  Login Forms Found: {auth['login_forms_found']}")
        if auth['login_endpoints']:
            print(f"  Login Endpoints:")
            for endpoint in auth['login_endpoints'][:5]:
                print(f"    • {endpoint}")

        # Session management info
        session = results['session_management']
        print(f"\n{Fore.CYAN}Session Management:{Style.RESET_ALL}")
        print(f"  Cookies Found: {len(session['cookies'])}")
        if session['cookies']:
            print(f"\n  Cookie Details:")
            for cookie in session['cookies'][:5]:
                print(f"    • {cookie['name']}")
                print(f"      Secure: {Fore.GREEN if cookie['secure'] else Fore.RED}{cookie['secure']}{Style.RESET_ALL}, "
                      f"HttpOnly: {Fore.GREEN if cookie['httponly'] else Fore.RED}{cookie['httponly']}{Style.RESET_ALL}, "
                      f"SameSite: {cookie['samesite'] or 'Not Set'}")

        # Vulnerabilities
        if results['vulnerabilities']:
            print(f"\n{Fore.CYAN}Issues Found: {len(results['vulnerabilities'])}{Style.RESET_ALL}")

            # Group by severity
            severity_counts = {}
            for vuln in results['vulnerabilities']:
                severity = vuln.get('severity', 'INFO')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1

            print("\nSeverity Breakdown:")
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                if severity in severity_counts:
                    color = Fore.RED if severity in ['CRITICAL', 'HIGH'] else Fore.YELLOW if severity == 'MEDIUM' else Fore.CYAN
                    print(f"  {color}{severity}: {severity_counts[severity]}{Style.RESET_ALL}")

            # Detailed findings
            print(f"\n{Fore.CYAN}Detailed Findings:{Style.RESET_ALL}")
            for i, vuln in enumerate(results['vulnerabilities'][:10], 1):
                severity_color = Fore.RED if vuln.get('severity') in ['CRITICAL', 'HIGH'] else Fore.YELLOW
                print(f"\n  {i}. {severity_color}[{vuln.get('severity', 'INFO')}]{Style.RESET_ALL} "
                      f"{vuln.get('subtype', 'issue').replace('_', ' ').title()}")
                print(f"     Description: {vuln.get('description', 'N/A')}")
                if 'location' in vuln:
                    print(f"     Location: {vuln['location']}")
                if 'recommendation' in vuln:
                    print(f"     Fix: {vuln['recommendation']}")

        # Recommendations
        if results['recommendations']:
            print(f"\n{Fore.CYAN}Recommendations:{Style.RESET_ALL}")
            for i, rec in enumerate(results['recommendations'][:10], 1):
                print(f"  {i}. {rec}")


def main():
    """Test authentication and session analyzer"""
    analyzer = AuthSessionAnalyzer()

    test_urls = [
        'https://ecom.bupa.com.sa/en/sme-landing',
        'https://ecom.bupa.com.sa/ar/sme-landing'
    ]

    for url in test_urls:
        results = analyzer.analyze(url, phone_number='7023389450')
        analyzer.print_results(results)


if __name__ == '__main__':
    main()
