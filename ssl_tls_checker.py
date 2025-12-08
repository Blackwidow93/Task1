#!/usr/bin/env python3
"""
SSL/TLS Configuration Checker
Analyzes SSL/TLS configuration and identifies weaknesses
"""

import ssl
import socket
from urllib.parse import urlparse
from typing import Dict, List
import requests
from colorama import Fore, Style
from datetime import datetime
import OpenSSL


class SSLTLSChecker:
    """Checks SSL/TLS configuration and security"""

    WEAK_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
    STRONG_PROTOCOLS = ['TLSv1.2', 'TLSv1.3']

    WEAK_CIPHERS = [
        'DES', 'RC4', 'MD5', 'NULL', 'EXPORT', 'anon',
        'ADH', 'AECDH', '3DES'
    ]

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    def analyze(self, url: str) -> Dict:
        """Analyze SSL/TLS configuration for a given URL"""
        results = {
            'url': url,
            'hostname': '',
            'port': 443,
            'certificate': {},
            'protocols': {},
            'vulnerabilities': [],
            'recommendations': [],
            'score': 100,
            'grade': 'A'
        }

        try:
            # Parse URL
            parsed = urlparse(url)
            hostname = parsed.netloc or parsed.path
            results['hostname'] = hostname

            # Remove port if specified in hostname
            if ':' in hostname:
                hostname, port = hostname.rsplit(':', 1)
                results['port'] = int(port)
                results['hostname'] = hostname

            # Check certificate
            cert_info = self._check_certificate(hostname, results['port'])
            results['certificate'] = cert_info

            # Check supported protocols
            protocol_info = self._check_protocols(hostname, results['port'])
            results['protocols'] = protocol_info

            # Check for vulnerabilities
            vulnerabilities = self._check_vulnerabilities(hostname, results['port'], cert_info, protocol_info)
            results['vulnerabilities'] = vulnerabilities

            # Calculate score
            results['score'] = self._calculate_score(cert_info, protocol_info, vulnerabilities)
            results['grade'] = self._calculate_grade(results['score'])

            # Generate recommendations
            results['recommendations'] = self._generate_recommendations(results)

        except Exception as e:
            results['error'] = f'Error: {str(e)}'

        return results

    def _check_certificate(self, hostname: str, port: int) -> Dict:
        """Check SSL certificate details"""
        cert_info = {
            'valid': False,
            'issuer': '',
            'subject': '',
            'valid_from': '',
            'valid_until': '',
            'expired': False,
            'days_until_expiry': None,
            'self_signed': False,
            'signature_algorithm': '',
            'key_size': None,
            'san': []
        }

        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cert_binary = ssock.getpeercert(binary_form=True)

                    # Parse certificate using OpenSSL
                    x509 = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_ASN1, cert_binary)

                    # Basic info
                    cert_info['valid'] = True
                    cert_info['issuer'] = cert.get('issuer', [])
                    cert_info['subject'] = cert.get('subject', [])

                    # Validity dates
                    not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    cert_info['valid_from'] = not_before.strftime('%Y-%m-%d')
                    cert_info['valid_until'] = not_after.strftime('%Y-%m-%d')

                    # Check expiry
                    days_until_expiry = (not_after - datetime.now()).days
                    cert_info['days_until_expiry'] = days_until_expiry
                    cert_info['expired'] = days_until_expiry < 0

                    # Signature algorithm
                    try:
                        cert_info['signature_algorithm'] = x509.get_signature_algorithm().decode('utf-8')
                    except Exception:
                        cert_info['signature_algorithm'] = 'Unknown'

                    # Key size
                    try:
                        public_key = x509.get_pubkey()
                        cert_info['key_size'] = public_key.bits()
                    except Exception:
                        cert_info['key_size'] = None

                    # Check if self-signed
                    cert_info['self_signed'] = x509.get_issuer() == x509.get_subject()

                    # Subject Alternative Names
                    if 'subjectAltName' in cert:
                        cert_info['san'] = [name[1] for name in cert['subjectAltName']]

        except ssl.SSLError as e:
            cert_info['error'] = f'SSL Error: {str(e)}'
        except socket.timeout:
            cert_info['error'] = 'Connection timeout'
        except Exception as e:
            cert_info['error'] = f'Error: {str(e)}'

        return cert_info

    def _check_protocols(self, hostname: str, port: int) -> Dict:
        """Check supported SSL/TLS protocols"""
        protocol_info = {
            'supported': [],
            'not_supported': [],
            'weak_protocols': [],
            'untested': []  # Protocols we couldn't test due to library limitations
        }

        # Map of protocol names to SSL context protocols
        protocols_to_check = {
            'SSLv2': None,  # Not supported in Python 3
            'SSLv3': None,  # Not supported in Python 3
            'TLSv1': ssl.TLSVersion.TLSv1 if hasattr(ssl, 'TLSVersion') else ssl.PROTOCOL_TLSv1,
            'TLSv1.1': ssl.TLSVersion.TLSv1_1 if hasattr(ssl, 'TLSVersion') else ssl.PROTOCOL_TLSv1_1,
            'TLSv1.2': ssl.TLSVersion.TLSv1_2 if hasattr(ssl, 'TLSVersion') else ssl.PROTOCOL_TLSv1_2,
            'TLSv1.3': ssl.TLSVersion.TLSv1_3 if hasattr(ssl, 'TLSVersion') and hasattr(ssl.TLSVersion, 'TLSv1_3') else None
        }

        for protocol_name, protocol_const in protocols_to_check.items():
            if protocol_const is None:
                # Can't test this protocol with current Python/OpenSSL version
                protocol_info['untested'].append(protocol_name)
                continue

            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                if hasattr(ssl, 'TLSVersion'):
                    context.minimum_version = protocol_const
                    context.maximum_version = protocol_const

                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        protocol_info['supported'].append(protocol_name)
                        if protocol_name in self.WEAK_PROTOCOLS:
                            protocol_info['weak_protocols'].append(protocol_name)
            except (ssl.SSLError, ConnectionResetError, OSError):
                protocol_info['not_supported'].append(protocol_name)
            except Exception:
                protocol_info['not_supported'].append(protocol_name)

        return protocol_info

    def _check_vulnerabilities(self, hostname: str, port: int, cert_info: Dict, protocol_info: Dict) -> List[Dict]:
        """Check for known SSL/TLS vulnerabilities"""
        vulnerabilities = []

        # Expired certificate
        if cert_info.get('expired'):
            vulnerabilities.append({
                'name': 'Expired Certificate',
                'severity': 'CRITICAL',
                'description': 'The SSL certificate has expired',
                'impact': 'Users will see security warnings'
            })

        # Certificate expiring soon
        elif cert_info.get('days_until_expiry') is not None and cert_info['days_until_expiry'] < 30:
            vulnerabilities.append({
                'name': 'Certificate Expiring Soon',
                'severity': 'MEDIUM',
                'description': f"Certificate expires in {cert_info['days_until_expiry']} days",
                'impact': 'Certificate needs renewal'
            })

        # Self-signed certificate
        if cert_info.get('self_signed'):
            vulnerabilities.append({
                'name': 'Self-Signed Certificate',
                'severity': 'HIGH',
                'description': 'Certificate is self-signed',
                'impact': 'Not trusted by browsers, users will see warnings'
            })

        # Weak key size
        key_size = cert_info.get('key_size')
        if key_size is not None and key_size > 0 and key_size < 2048:
            vulnerabilities.append({
                'name': 'Weak RSA Key Size',
                'severity': 'HIGH',
                'description': f"RSA key size is {key_size} bits",
                'impact': 'Vulnerable to cryptographic attacks'
            })

        # Weak signature algorithm
        weak_algos = ['md5', 'sha1']
        sig_algo = cert_info.get('signature_algorithm', '').lower()
        if any(weak in sig_algo for weak in weak_algos):
            vulnerabilities.append({
                'name': 'Weak Signature Algorithm',
                'severity': 'HIGH',
                'description': f"Using weak signature algorithm: {cert_info.get('signature_algorithm')}",
                'impact': 'Vulnerable to collision attacks'
            })

        # Weak protocols
        if protocol_info.get('weak_protocols'):
            vulnerabilities.append({
                'name': 'Weak SSL/TLS Protocols Enabled',
                'severity': 'HIGH',
                'description': f"Weak protocols enabled: {', '.join(protocol_info['weak_protocols'])}",
                'impact': 'Vulnerable to POODLE, BEAST, and other attacks'
            })

        # Missing TLS 1.3 - only report if we actually tested it
        if ('TLSv1.3' in protocol_info.get('not_supported', []) and
            'TLSv1.3' not in protocol_info.get('untested', [])):
            vulnerabilities.append({
                'name': 'TLS 1.3 Not Supported',
                'severity': 'INFO',
                'description': 'Server does not support TLS 1.3',
                'impact': 'Missing latest security improvements'
            })

        return vulnerabilities

    def _calculate_score(self, cert_info: Dict, protocol_info: Dict, vulnerabilities: List[Dict]) -> int:
        """Calculate SSL/TLS security score"""
        score = 100

        # Deduct points for vulnerabilities
        for vuln in vulnerabilities:
            if vuln['severity'] == 'CRITICAL':
                score -= 40
            elif vuln['severity'] == 'HIGH':
                score -= 20
            elif vuln['severity'] == 'MEDIUM':
                score -= 10
            elif vuln['severity'] == 'LOW':
                score -= 5
            # INFO severity doesn't deduct points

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
        """Generate recommendations"""
        recommendations = []

        for vuln in results['vulnerabilities']:
            if vuln['severity'] == 'CRITICAL':
                recommendations.append(f"[CRITICAL] {vuln['name']}: {vuln['description']}")
            elif vuln['severity'] == 'HIGH':
                recommendations.append(f"[HIGH] {vuln['name']}: {vuln['description']}")
            elif vuln['severity'] == 'MEDIUM':
                recommendations.append(f"[MEDIUM] {vuln['name']}: {vuln['description']}")
            else:
                recommendations.append(f"[LOW] {vuln['name']}: {vuln['description']}")

        # Best practices
        if not recommendations:
            recommendations.append("[INFO] SSL/TLS configuration follows security best practices")

        return recommendations

    def print_results(self, results: Dict):
        """Print SSL/TLS analysis results"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}SSL/TLS Configuration Analysis{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"URL: {results['url']}")
        print(f"Hostname: {results['hostname']}:{results['port']}")

        if 'error' in results:
            print(f"{Fore.RED}Error: {results['error']}{Style.RESET_ALL}")
            return

        # Overall score
        grade_color = Fore.GREEN if results['grade'] in ['A', 'B'] else Fore.YELLOW if results['grade'] == 'C' else Fore.RED
        print(f"\nOverall Score: {grade_color}{results['score']}/100 (Grade: {results['grade']}){Style.RESET_ALL}")

        # Certificate info
        cert = results['certificate']
        if cert.get('valid'):
            days_until_expiry = cert.get('days_until_expiry')
            days_str = str(days_until_expiry) if days_until_expiry is not None else 'Unknown'

            key_size = cert.get('key_size')
            key_size_str = f"{key_size} bits" if key_size is not None else 'Unknown'

            print(f"\n{Fore.CYAN}Certificate Information:{Style.RESET_ALL}")
            print(f"  Valid From: {cert.get('valid_from')}")
            print(f"  Valid Until: {cert.get('valid_until')}")
            print(f"  Days Until Expiry: {days_str}")
            print(f"  Key Size: {key_size_str}")
            print(f"  Signature Algorithm: {cert.get('signature_algorithm')}")
            print(f"  Self-Signed: {'Yes' if cert.get('self_signed') else 'No'}")

        # Protocols
        protocols = results['protocols']
        if protocols.get('supported'):
            print(f"\n{Fore.GREEN}Supported Protocols:{Style.RESET_ALL}")
            for proto in protocols['supported']:
                color = Fore.RED if proto in self.WEAK_PROTOCOLS else Fore.GREEN
                print(f"  {color}• {proto}{Style.RESET_ALL}")

        # Vulnerabilities
        if results['vulnerabilities']:
            print(f"\n{Fore.RED}Vulnerabilities Found:{Style.RESET_ALL}")
            for vuln in results['vulnerabilities']:
                severity_color = Fore.RED if vuln['severity'] in ['CRITICAL', 'HIGH'] else Fore.YELLOW
                print(f"  {severity_color}[{vuln['severity']}]{Style.RESET_ALL} {vuln['name']}")
                print(f"    Description: {vuln['description']}")
                print(f"    Impact: {vuln['impact']}")

        # Recommendations
        if results['recommendations']:
            print(f"\n{Fore.CYAN}Recommendations:{Style.RESET_ALL}")
            for i, rec in enumerate(results['recommendations'], 1):
                print(f"  {i}. {rec}")


def main():
    """Test SSL/TLS checker"""
    checker = SSLTLSChecker()

    test_urls = [
        'https://ecom.bupa.com.sa/en/sme-landing',
        'https://ecom.bupa.com.sa/ar/sme-landing'
    ]

    for url in test_urls:
        results = checker.analyze(url)
        checker.print_results(results)


if __name__ == '__main__':
    main()
