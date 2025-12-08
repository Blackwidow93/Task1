#!/usr/bin/env python3
"""
Vulnerability Assessment Report Generator
Generates professional markdown reports from scan results
"""

from datetime import datetime
from typing import Dict, List
import json


class ReportGenerator:
    """Generates professional vulnerability assessment reports"""

    def __init__(self):
        self.report_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    def generate_report(self, results: Dict, output_file: str = None) -> str:
        """Generate a comprehensive vulnerability assessment report"""

        # Build report sections
        report_sections = []

        # 1. Title and Executive Summary
        report_sections.append(self._generate_title(results))
        report_sections.append(self._generate_executive_summary(results))

        # 2. Scope and Methodology
        report_sections.append(self._generate_scope(results))
        report_sections.append(self._generate_methodology())

        # 3. Overall Assessment Summary
        report_sections.append(self._generate_overall_summary(results))

        # 4. Detailed Findings by Category
        if results.get('security_headers'):
            report_sections.append(self._generate_security_headers_section(results['security_headers']))

        if results.get('ssl_tls'):
            report_sections.append(self._generate_ssl_tls_section(results['ssl_tls']))

        if results.get('owasp'):
            report_sections.append(self._generate_owasp_section(results['owasp']))

        if results.get('input_validation'):
            report_sections.append(self._generate_input_validation_section(results['input_validation']))

        if results.get('auth_session'):
            report_sections.append(self._generate_auth_session_section(results['auth_session']))

        # 5. Risk Matrix
        report_sections.append(self._generate_risk_matrix(results))

        # 6. Prioritized Recommendations
        report_sections.append(self._generate_recommendations(results))

        # 7. Conclusion
        report_sections.append(self._generate_conclusion(results))

        # 8. Appendices
        report_sections.append(self._generate_appendices(results))

        # Combine all sections
        report = '\n\n'.join(report_sections)

        # Save to file if specified
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(report)

        return report

    def _generate_title(self, results: Dict) -> str:
        """Generate report title and header"""
        return f"""# Vulnerability Assessment Report

**Target:** {results.get('target_url', 'N/A')}
**Assessment Date:** {self.report_date}
**Assessor:** Internal IT Security Team
**Report Classification:** CONFIDENTIAL"""

    def _generate_executive_summary(self, results: Dict) -> str:
        """Generate executive summary"""
        overall_score = self._calculate_overall_score(results)
        overall_grade = self._calculate_overall_grade(overall_score)
        total_vulns = self._count_total_vulnerabilities(results)
        critical_high = self._count_critical_high_vulnerabilities(results)

        summary = f"""## Executive Summary

This vulnerability assessment was conducted on the Bupa Saudi Arabia e-commerce platform to identify security vulnerabilities and provide recommendations for remediation. The assessment covered common OWASP Top 10 vulnerabilities, security headers, SSL/TLS configuration, input validation, and authentication/session management.

### Key Findings

- **Overall Security Score:** {overall_score}/100 (Grade: **{overall_grade}**)
- **Total Vulnerabilities Identified:** {total_vulns}
- **Critical/High Severity Issues:** {critical_high}

### Risk Level Assessment

"""
        if overall_grade in ['A', 'B']:
            summary += "**Overall Risk Level:** LOW to MEDIUM\n\n"
            summary += "The application demonstrates good security practices with minor issues that should be addressed to further improve security posture."
        elif overall_grade == 'C':
            summary += "**Overall Risk Level:** MEDIUM\n\n"
            summary += "The application has several security issues that require attention. Immediate remediation of high-severity vulnerabilities is recommended."
        else:
            summary += "**Overall Risk Level:** HIGH to CRITICAL\n\n"
            summary += "The application has significant security vulnerabilities that pose substantial risk. Immediate action is required to address critical and high-severity issues."

        return summary

    def _generate_scope(self, results: Dict) -> str:
        """Generate scope section"""
        target_urls = results.get('target_urls', [results.get('target_url', 'N/A')])

        scope = f"""## Assessment Scope

### Target URLs

"""
        for url in target_urls:
            scope += f"- {url}\n"

        scope += """
### Testing Categories

1. **OWASP Top 10 Vulnerabilities**
   - Injection attacks (SQL, XSS, etc.)
   - Broken authentication and session management
   - Sensitive data exposure
   - XML External Entities (XXE)
   - Broken access control
   - Security misconfiguration
   - Cross-site scripting (XSS)
   - Insecure deserialization
   - Using components with known vulnerabilities
   - Insufficient logging and monitoring

2. **Security Headers Analysis**
   - HTTP security headers assessment
   - Information disclosure prevention

3. **SSL/TLS Configuration**
   - Certificate validity and strength
   - Supported protocols and cipher suites
   - Known SSL/TLS vulnerabilities

4. **Input Validation Testing**
   - Form input validation
   - Client-side vs server-side validation
   - Boundary testing

5. **Authentication & Session Management**
   - Login mechanism security
   - Session management
   - Cookie security attributes"""

        return scope

    def _generate_methodology(self) -> str:
        """Generate methodology section"""
        return """## Methodology

This assessment utilized a combination of automated scanning tools and manual testing techniques:

### Automated Testing
- Custom Python-based vulnerability scanners
- Security header analyzers
- SSL/TLS configuration checkers
- OWASP Top 10 vulnerability testers

### Manual Testing
- Manual code review
- Business logic testing
- Authentication flow analysis
- Authorization testing

### Testing Approach
1. **Reconnaissance:** Gather information about the target application
2. **Vulnerability Scanning:** Automated scans for common vulnerabilities
3. **Manual Testing:** In-depth manual verification of findings
4. **Exploitation Verification:** Confirm exploitability of identified vulnerabilities
5. **Documentation:** Document all findings with evidence and recommendations

### Testing Constraints
- Testing was performed during business hours
- No denial-of-service attacks were conducted
- No actual exploitation of vulnerabilities beyond proof of concept
- Testing was limited to authorized scope only"""

    def _generate_overall_summary(self, results: Dict) -> str:
        """Generate overall summary table"""
        summary = """## Overall Assessment Summary

| Assessment Category | Score | Grade | Critical | High | Medium | Low | Info |
|-------------------|-------|-------|----------|------|--------|-----|------|
"""

        categories = [
            ('Security Headers', 'security_headers'),
            ('SSL/TLS Configuration', 'ssl_tls'),
            ('OWASP Top 10', 'owasp'),
            ('Input Validation', 'input_validation'),
            ('Authentication/Session', 'auth_session')
        ]

        for name, key in categories:
            if key in results and results[key]:
                data = results[key]
                score = data.get('score', 0)
                grade = data.get('grade', 'N/A')
                vulns = data.get('vulnerabilities', [])

                counts = self._count_by_severity(vulns)
                summary += f"| {name} | {score}/100 | {grade} | {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} |\n"

        # Overall row
        overall_score = self._calculate_overall_score(results)
        overall_grade = self._calculate_overall_grade(overall_score)
        all_vulns = self._get_all_vulnerabilities(results)
        counts = self._count_by_severity(all_vulns)

        summary += f"| **OVERALL** | **{overall_score}/100** | **{overall_grade}** | **{counts['CRITICAL']}** | **{counts['HIGH']}** | **{counts['MEDIUM']}** | **{counts['LOW']}** | **{counts['INFO']}** |\n"

        return summary

    def _generate_security_headers_section(self, data: Dict) -> str:
        """Generate security headers section"""
        section = f"""## Security Headers Analysis

**Score:** {data.get('score', 0)}/100 | **Grade:** {data.get('grade', 'N/A')}

### Missing Security Headers

"""
        if data.get('missing_headers'):
            for header in data['missing_headers']:
                section += f"""#### {header['header']} [{header['severity']}]

- **Description:** {header['description']}
- **Recommended Value:** `{header['recommended']}`
- **Impact:** Missing this header can expose the application to security risks

"""
        else:
            section += "✅ All critical security headers are present.\n\n"

        section += "### Present Security Headers\n\n"
        if data.get('present_headers'):
            for header in data['present_headers']:
                section += f"- **{header['header']}:** `{header['value']}`\n"
        else:
            section += "No security headers detected.\n"

        section += "\n### Information Disclosure\n\n"
        if data.get('information_disclosure'):
            for disclosure in data['information_disclosure']:
                section += f"- **{disclosure['header']}:** Reveals `{disclosure['value']}`\n"
        else:
            section += "✅ No information disclosure headers detected.\n"

        return section

    def _generate_ssl_tls_section(self, data: Dict) -> str:
        """Generate SSL/TLS section"""
        section = f"""## SSL/TLS Configuration

**Score:** {data.get('score', 0)}/100 | **Grade:** {data.get('grade', 'N/A')}

### Certificate Information

"""
        cert = data.get('certificate', {})
        if cert.get('valid'):
            days_until_expiry = cert.get('days_until_expiry')
            days_str = str(days_until_expiry) if days_until_expiry is not None else 'Unknown'

            key_size = cert.get('key_size')
            key_size_str = f"{key_size} bits" if key_size is not None else 'Unknown'

            section += f"""- **Valid From:** {cert.get('valid_from', 'N/A')}
- **Valid Until:** {cert.get('valid_until', 'N/A')}
- **Days Until Expiry:** {days_str}
- **Key Size:** {key_size_str}
- **Signature Algorithm:** {cert.get('signature_algorithm', 'N/A')}
- **Self-Signed:** {'Yes ⚠️' if cert.get('self_signed') else 'No ✅'}

"""

        section += "### Supported Protocols\n\n"
        protocols = data.get('protocols', {})
        if protocols.get('supported'):
            for proto in protocols['supported']:
                marker = "⚠️" if proto in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'] else "✅"
                section += f"- {marker} {proto}\n"

        section += "\n### Vulnerabilities\n\n"
        if data.get('vulnerabilities'):
            for vuln in data['vulnerabilities']:
                section += f"""#### {vuln['name']} [{vuln['severity']}]

- **Description:** {vuln['description']}
- **Impact:** {vuln['impact']}

"""
        else:
            section += "✅ No SSL/TLS vulnerabilities detected.\n"

        return section

    def _generate_owasp_section(self, data: Dict) -> str:
        """Generate OWASP Top 10 section"""
        section = f"""## OWASP Top 10 Vulnerability Assessment

**Score:** {data.get('score', 0)}/100 | **Grade:** {data.get('grade', 'N/A')}

"""
        findings = data.get('findings', {})

        for category, issues in findings.items():
            if issues:
                category_name = category.replace('_', ' ').title()
                section += f"### {category_name}\n\n"

                for issue in issues[:10]:  # Limit to 10 per category
                    severity = issue.get('severity', 'INFO')
                    section += f"""#### [{severity}] {issue.get('subtype', 'Issue').replace('_', ' ').title()}

- **Description:** {issue.get('description', 'N/A')}
- **Location:** {issue.get('location', 'N/A')}
"""
                    if 'payload' in issue:
                        section += f"- **Test Payload:** `{issue['payload'][:100]}`\n"
                    if 'recommendation' in issue:
                        section += f"- **Recommendation:** {issue['recommendation']}\n"

                    section += "\n"

        if not any(findings.values()):
            section += "✅ No OWASP Top 10 vulnerabilities detected in this assessment.\n"

        return section

    def _generate_input_validation_section(self, data: Dict) -> str:
        """Generate input validation section"""
        section = f"""## Input Validation Testing

**Score:** {data.get('score', 0)}/100 | **Grade:** {data.get('grade', 'N/A')}

**Forms Tested:** {data.get('forms_tested', 0)}
**Inputs Tested:** {data.get('inputs_tested', 0)}

### Validation Issues Summary

"""
        issues = data.get('validation_issues', {})
        section += f"""- **Missing Validation:** {len(issues.get('missing_validation', []))}
- **Weak Validation:** {len(issues.get('weak_validation', []))}
- **Client-Side Only:** {len(issues.get('client_side_only', []))}
- **Injection Possible:** {len(issues.get('injection_possible', []))}

### Detailed Findings

"""
        if data.get('vulnerabilities'):
            for vuln in data['vulnerabilities'][:15]:  # Limit to 15
                section += f"""#### {vuln.get('subtype', 'Issue').replace('_', ' ').title()} [{vuln.get('severity', 'INFO')}]

- **Location:** {vuln.get('location', 'N/A')}
- **Description:** {vuln.get('description', 'N/A')}
- **Recommendation:** {vuln.get('recommendation', 'N/A')}

"""
        else:
            section += "✅ Input validation appears to be properly implemented.\n"

        return section

    def _generate_auth_session_section(self, data: Dict) -> str:
        """Generate authentication and session section"""
        section = f"""## Authentication & Session Management

**Score:** {data.get('score', 0)}/100 | **Grade:** {data.get('grade', 'N/A')}

### Authentication Mechanisms

"""
        auth = data.get('authentication', {})
        section += f"""- **Login Forms Found:** {auth.get('login_forms_found', 0)}
- **Login Endpoints:** {len(auth.get('login_endpoints', []))}

"""
        if auth.get('login_endpoints'):
            section += "**Identified Endpoints:**\n"
            for endpoint in auth['login_endpoints']:
                section += f"- {endpoint}\n"

        section += "\n### Session Management\n\n"
        session = data.get('session_management', {})
        section += f"**Cookies Found:** {len(session.get('cookies', []))}\n\n"

        if session.get('cookies'):
            section += "| Cookie Name | Secure | HttpOnly | SameSite |\n"
            section += "|-------------|--------|----------|----------|\n"
            for cookie in session['cookies']:
                secure = "✅" if cookie.get('secure') else "❌"
                httponly = "✅" if cookie.get('httponly') else "❌"
                samesite = cookie.get('samesite') or "❌ Not Set"
                section += f"| {cookie.get('name', 'N/A')} | {secure} | {httponly} | {samesite} |\n"

        section += "\n### Identified Issues\n\n"
        if data.get('vulnerabilities'):
            for vuln in data['vulnerabilities'][:10]:
                section += f"""#### {vuln.get('subtype', 'Issue').replace('_', ' ').title()} [{vuln.get('severity', 'INFO')}]

- **Description:** {vuln.get('description', 'N/A')}
- **Recommendation:** {vuln.get('recommendation', 'N/A')}

"""
        else:
            section += "✅ No significant authentication or session management issues detected.\n"

        return section

    def _generate_risk_matrix(self, results: Dict) -> str:
        """Generate risk matrix"""
        all_vulns = self._get_all_vulnerabilities(results)
        counts = self._count_by_severity(all_vulns)

        matrix = """## Risk Matrix

| Risk Level | Count | Priority | Recommended Timeline |
|------------|-------|----------|---------------------|
| 🔴 Critical | {} | P0 | Immediate (24-48 hours) |
| 🟠 High | {} | P1 | Urgent (1 week) |
| 🟡 Medium | {} | P2 | Important (2-4 weeks) |
| 🔵 Low | {} | P3 | Normal (1-3 months) |
| ⚪ Info | {} | P4 | Informational |

### Risk Scoring Methodology

- **Critical (9.0-10.0):** Vulnerabilities that can be exploited remotely, require no authentication, and lead to system compromise
- **High (7.0-8.9):** Vulnerabilities that can lead to significant data exposure or system compromise with minimal complexity
- **Medium (4.0-6.9):** Vulnerabilities that require some user interaction or specific conditions to exploit
- **Low (0.1-3.9):** Vulnerabilities with minimal impact or high exploitation complexity
- **Informational:** Security best practices and recommendations with no immediate exploitability
""".format(
            counts['CRITICAL'],
            counts['HIGH'],
            counts['MEDIUM'],
            counts['LOW'],
            counts['INFO']
        )

        return matrix

    def _generate_recommendations(self, results: Dict) -> str:
        """Generate prioritized recommendations"""
        recs = """## Prioritized Recommendations

### Immediate Actions (Critical Priority)

"""
        all_vulns = self._get_all_vulnerabilities(results)
        critical = [v for v in all_vulns if v.get('severity') == 'CRITICAL']

        if critical:
            for i, vuln in enumerate(critical, 1):
                recs += f"{i}. **{vuln.get('type', 'Issue').replace('_', ' ').title()}:** "
                recs += vuln.get('recommendation', vuln.get('description', 'N/A')) + "\n"
        else:
            recs += "✅ No critical vulnerabilities identified.\n"

        recs += "\n### High Priority Actions\n\n"
        high = [v for v in all_vulns if v.get('severity') == 'HIGH']

        if high:
            for i, vuln in enumerate(high[:10], 1):  # Top 10
                recs += f"{i}. **{vuln.get('type', 'Issue').replace('_', ' ').title()}:** "
                recs += vuln.get('recommendation', vuln.get('description', 'N/A')) + "\n"
        else:
            recs += "✅ No high-severity vulnerabilities identified.\n"

        recs += """
### Security Best Practices

1. **Implement Security Headers:** Add all missing security headers (CSP, HSTS, X-Frame-Options, etc.)
2. **Enable HTTPS Everywhere:** Ensure all resources are loaded over HTTPS
3. **Strong Password Policy:** Enforce minimum 12 characters with complexity requirements
4. **Multi-Factor Authentication:** Implement MFA for all user accounts
5. **Regular Security Updates:** Keep all frameworks and dependencies up to date
6. **Security Awareness Training:** Train development team on secure coding practices
7. **Automated Security Testing:** Integrate security testing into CI/CD pipeline
8. **Regular Penetration Testing:** Conduct comprehensive penetration tests quarterly
9. **Security Logging and Monitoring:** Implement comprehensive security event logging
10. **Incident Response Plan:** Develop and maintain an incident response procedure
"""

        return recs

    def _generate_conclusion(self, results: Dict) -> str:
        """Generate conclusion"""
        overall_score = self._calculate_overall_score(results)
        overall_grade = self._calculate_overall_grade(overall_score)
        total_vulns = self._count_total_vulnerabilities(results)

        conclusion = f"""## Conclusion

This vulnerability assessment identified **{total_vulns} security issues** across the tested Bupa Saudi Arabia e-commerce platform. The overall security score of **{overall_score}/100 (Grade: {overall_grade})** """

        if overall_grade in ['A', 'B']:
            conclusion += "indicates a relatively strong security posture with room for improvement.\n\n"
        elif overall_grade == 'C':
            conclusion += "indicates moderate security concerns that should be addressed promptly.\n\n"
        else:
            conclusion += "indicates significant security weaknesses requiring immediate attention.\n\n"

        conclusion += """The assessment focused on common vulnerability categories including OWASP Top 10, security headers, SSL/TLS configuration, input validation, and authentication/session management.

### Key Takeaways

1. Prioritize remediation of critical and high-severity vulnerabilities
2. Implement comprehensive input validation and output encoding
3. Strengthen authentication and session management controls
4. Ensure all security headers are properly configured
5. Maintain up-to-date SSL/TLS configuration
6. Establish regular security testing practices

### Next Steps

1. **Immediate (1 week):** Address all critical and high-severity vulnerabilities
2. **Short-term (1 month):** Fix medium-severity issues and implement missing security controls
3. **Medium-term (3 months):** Complete all recommended security improvements
4. **Ongoing:** Establish continuous security testing and monitoring

For questions or clarification regarding any findings in this report, please contact the Internal IT Security Team.
"""

        return conclusion

    def _generate_appendices(self, results: Dict) -> str:
        """Generate appendices"""
        appendices = """## Appendices

### Appendix A: Testing Tools

- **Custom Python Vulnerability Scanners**
  - Security Headers Analyzer
  - SSL/TLS Configuration Checker
  - OWASP Top 10 Vulnerability Tester
  - Input Validation Tester
  - Authentication & Session Analyzer

- **Python Libraries Used**
  - requests 2.31.0
  - beautifulsoup4 4.12.3
  - sslyze 6.0.0
  - cryptography 42.0.5

### Appendix B: References

1. OWASP Top 10 - 2021: https://owasp.org/www-project-top-ten/
2. OWASP Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
3. CWE Top 25: https://cwe.mitre.org/top25/
4. NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
5. Mozilla Security Guidelines: https://infosec.mozilla.org/guidelines/web_security

### Appendix C: Glossary

- **XSS (Cross-Site Scripting):** Injection of malicious scripts into web pages
- **CSRF (Cross-Site Request Forgery):** Unauthorized commands transmitted from a user
- **SQL Injection:** Code injection technique to execute malicious SQL statements
- **HSTS (HTTP Strict Transport Security):** Forces HTTPS connections
- **CSP (Content Security Policy):** Prevents XSS and data injection attacks
- **MFA (Multi-Factor Authentication):** Authentication using multiple verification methods

---

**End of Report**

*This report contains confidential information and is intended solely for the use of Bupa Saudi Arabia IT Security Team.*
"""

        return appendices

    # Helper methods

    def _calculate_overall_score(self, results: Dict) -> int:
        """Calculate overall security score"""
        scores = []
        weights = {
            'security_headers': 1.0,
            'ssl_tls': 1.5,
            'owasp': 2.0,
            'input_validation': 1.5,
            'auth_session': 2.0
        }

        total_weight = 0
        weighted_sum = 0

        for key, weight in weights.items():
            if key in results and results[key]:
                score = results[key].get('score', 0)
                weighted_sum += score * weight
                total_weight += weight

        if total_weight > 0:
            return int(weighted_sum / total_weight)
        return 0

    def _calculate_overall_grade(self, score: int) -> str:
        """Calculate overall grade"""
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

    def _count_total_vulnerabilities(self, results: Dict) -> int:
        """Count total vulnerabilities"""
        return len(self._get_all_vulnerabilities(results))

    def _count_critical_high_vulnerabilities(self, results: Dict) -> int:
        """Count critical and high severity vulnerabilities"""
        all_vulns = self._get_all_vulnerabilities(results)
        return len([v for v in all_vulns if v.get('severity') in ['CRITICAL', 'HIGH']])

    def _get_all_vulnerabilities(self, results: Dict) -> List[Dict]:
        """Get all vulnerabilities from all categories"""
        all_vulns = []

        for category in ['security_headers', 'ssl_tls', 'owasp', 'input_validation', 'auth_session']:
            if category in results and results[category]:
                vulns = results[category].get('vulnerabilities', [])
                all_vulns.extend(vulns)

        return all_vulns

    def _count_by_severity(self, vulnerabilities: List[Dict]) -> Dict[str, int]:
        """Count vulnerabilities by severity"""
        counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }

        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'INFO')
            if severity in counts:
                counts[severity] += 1

        return counts


def main():
    """Test report generator"""
    # Sample results for testing
    sample_results = {
        'target_url': 'https://ecom.bupa.com.sa',
        'target_urls': [
            'https://ecom.bupa.com.sa/en/sme-landing',
            'https://ecom.bupa.com.sa/ar/sme-landing'
        ],
        'security_headers': {
            'score': 75,
            'grade': 'C',
            'missing_headers': [],
            'present_headers': [],
            'information_disclosure': [],
            'vulnerabilities': []
        },
        'ssl_tls': {
            'score': 90,
            'grade': 'A',
            'certificate': {},
            'protocols': {},
            'vulnerabilities': []
        },
        'owasp': {
            'score': 85,
            'grade': 'B',
            'findings': {},
            'vulnerabilities': []
        },
        'input_validation': {
            'score': 80,
            'grade': 'B',
            'validation_issues': {},
            'vulnerabilities': []
        },
        'auth_session': {
            'score': 88,
            'grade': 'B',
            'authentication': {},
            'session_management': {},
            'vulnerabilities': []
        }
    }

    generator = ReportGenerator()
    report = generator.generate_report(sample_results, 'va_report.md')
    print("Report generated: va_report.md")


if __name__ == '__main__':
    main()
