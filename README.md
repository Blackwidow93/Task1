# Vulnerability Assessment Suite for Bupa Saudi Arabia

A comprehensive Python-based vulnerability assessment toolkit designed for internal security testing of the Bupa Saudi Arabia e-commerce platform.

## 🎯 Overview

This toolkit performs automated security testing across multiple vulnerability categories:

- **OWASP Top 10 Vulnerabilities** - Tests for injection, XSS, broken authentication, etc.
- **Security Headers Analysis** - Validates HTTP security headers configuration
- **SSL/TLS Configuration** - Checks certificate validity and encryption strength
- **Input Validation Testing** - Tests form inputs for proper validation
- **Authentication & Session Management** - Analyzes login mechanisms and session security

## 📋 Requirements

- Python 3.8 or higher
- pip (Python package manager)
- Internet connection for target URL access

## 🚀 Installation

1. **Install Python Dependencies**

```bash
pip install -r requirements.txt
```

The following packages will be installed:
- requests
- beautifulsoup4
- sslyze
- cryptography
- lxml
- colorama
- tabulate
- validators

## 📖 Usage

### Basic Scan

Scan a single URL:

```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa/en/sme-landing
```

### Multiple URLs

Scan multiple URLs in one assessment:

```bash
python vulnerability_scanner.py \
  https://ecom.bupa.com.sa/en/sme-landing \
  https://ecom.bupa.com.sa/ar/sme-landing
```

### With Phone Number for Testing

Include a phone number for form testing:

```bash
python vulnerability_scanner.py \
  https://ecom.bupa.com.sa/en/sme-landing \
  --phone 7023389450 \
  --output va_report.md
```

### Custom Timeout

Set custom timeout for requests (default: 10 seconds):

```bash
python vulnerability_scanner.py \
  https://ecom.bupa.com.sa \
  --timeout 15
```

### Command-Line Options

```
usage: vulnerability_scanner.py [-h] [-p PHONE] [-o OUTPUT] [-t TIMEOUT] [--no-color] urls [urls ...]

positional arguments:
  urls                  Target URLs to scan

optional arguments:
  -h, --help            Show this help message and exit
  -p PHONE, --phone PHONE
                        Phone number for testing (e.g., 7023389450)
  -o OUTPUT, --output OUTPUT
                        Output report file (markdown format)
  -t TIMEOUT, --timeout TIMEOUT
                        Request timeout in seconds (default: 10)
  --no-color            Disable colored output
```

## 🧪 Running Individual Modules

Each module can be run independently for focused testing:

### Security Headers Analysis

```bash
python security_headers.py
```

### SSL/TLS Configuration Check

```bash
python ssl_tls_checker.py
```

### OWASP Top 10 Vulnerability Testing

```bash
python owasp_top10_tester.py
```

### Input Validation Testing

```bash
python input_validation_tester.py
```

### Authentication & Session Analysis

```bash
python auth_session_analyzer.py
```

## 📊 Report Output

The scanner generates a comprehensive markdown report containing:

1. **Executive Summary** - High-level overview and risk assessment
2. **Scope & Methodology** - Testing scope and approach
3. **Overall Assessment Summary** - Scores and grades by category
4. **Detailed Findings** - Vulnerabilities organized by category
5. **Risk Matrix** - Prioritized vulnerabilities by severity
6. **Recommendations** - Actionable remediation steps
7. **Appendices** - Tools, references, and glossary

### Sample Report Structure

```markdown
# Vulnerability Assessment Report

## Executive Summary
- Overall Security Score: 85/100 (Grade: B)
- Total Vulnerabilities: 12
- Critical/High Severity: 3

## Detailed Findings

### Security Headers Analysis
- Missing HSTS header [HIGH]
- Missing CSP header [HIGH]

### SSL/TLS Configuration
- TLS 1.3 not supported [LOW]

### OWASP Top 10
- Possible SQL injection in login form [CRITICAL]
- XSS vulnerability detected [HIGH]

...
```

## 🔍 What Each Module Tests

### 1. Security Headers Analyzer
- Strict-Transport-Security (HSTS)
- X-Frame-Options
- X-Content-Type-Options
- Content-Security-Policy (CSP)
- X-XSS-Protection
- Referrer-Policy
- Permissions-Policy
- Information disclosure headers (Server, X-Powered-By)

### 2. SSL/TLS Checker
- Certificate validity and expiration
- Certificate key size and signature algorithm
- Supported TLS protocols
- Weak protocol detection (SSLv2, SSLv3, TLS 1.0, 1.1)
- Known SSL/TLS vulnerabilities

### 3. OWASP Top 10 Tester
- SQL Injection
- Cross-Site Scripting (XSS)
- Broken Authentication
- Sensitive Data Exposure
- XML External Entities (XXE)
- Broken Access Control
- Security Misconfiguration
- Insecure Deserialization
- Using Components with Known Vulnerabilities

### 4. Input Validation Tester
- Buffer overflow attempts
- Special character handling
- SQL injection payloads
- XSS payloads
- Path traversal attempts
- Command injection tests
- Email/phone/URL format validation
- Client-side vs server-side validation

### 5. Authentication & Session Analyzer
- Login form security (HTTP vs HTTPS, GET vs POST)
- Session cookie attributes (Secure, HttpOnly, SameSite)
- Session ID strength and randomness
- Account enumeration vulnerabilities
- Password policy enforcement
- "Remember Me" functionality

## ⚠️ Important Security Notes

### Authorization Required

This toolkit is designed for **authorized internal security testing only**. Ensure you have:

1. Written authorization from management
2. Defined scope of testing
3. Approval for testing timeframes
4. Coordination with relevant teams

### Safe Testing Practices

- All tests are designed to be **non-destructive**
- No DoS attacks are performed
- Rate limiting is implemented to avoid overwhelming servers
- No actual exploitation beyond proof of concept
- Sensitive data is never extracted or stored

### Best Practices

1. **Notify stakeholders** before running scans
2. **Test during off-peak hours** when possible
3. **Review findings** with development team
4. **Track remediation** progress
5. **Re-scan** after fixes are applied

## 📁 File Structure

```
.
├── vulnerability_scanner.py      # Main orchestrator script
├── security_headers.py           # Security headers analyzer
├── ssl_tls_checker.py           # SSL/TLS configuration checker
├── owasp_top10_tester.py        # OWASP Top 10 vulnerability tester
├── input_validation_tester.py   # Input validation tester
├── auth_session_analyzer.py     # Authentication & session analyzer
├── report_generator.py          # Markdown report generator
├── requirements.txt             # Python dependencies
└── README.md                    # This file
```

## 🔧 Troubleshooting

### SSL Certificate Errors

If you encounter SSL certificate verification errors:

```python
# The tools handle this automatically with verify=True
# but you can check certificate details separately
```

### Connection Timeouts

Increase timeout if target is slow to respond:

```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa --timeout 30
```

### Import Errors

Ensure all dependencies are installed:

```bash
pip install -r requirements.txt --upgrade
```

### Module Not Found

Run from the correct directory:

```bash
cd /home/user/Task1
python vulnerability_scanner.py <url>
```

## 📈 Interpreting Results

### Severity Levels

- **CRITICAL (9.0-10.0)**: Immediate action required, system compromise possible
- **HIGH (7.0-8.9)**: Urgent attention needed, significant risk
- **MEDIUM (4.0-6.9)**: Important to fix, moderate risk
- **LOW (0.1-3.9)**: Should be addressed, minimal immediate risk
- **INFO**: Informational, best practices

### Security Grades

- **A (90-100)**: Excellent security posture
- **B (80-89)**: Good security with minor improvements needed
- **C (70-79)**: Acceptable but requires attention
- **D (60-69)**: Poor security, significant improvements needed
- **F (0-59)**: Critical security issues, immediate action required

## 🤝 Contributing

For internal use only. If you find bugs or have suggestions:

1. Document the issue clearly
2. Provide reproduction steps
3. Submit to IT Security Team
4. Include logs and error messages

## 📝 License

Internal use only - Bupa Saudi Arabia IT Security Team

## 👥 Contact

For questions or support:
- IT Security Team
- Internal Security Portal
- Security Email: [your-security-team@bupa.com.sa]

## 🔄 Changelog

### Version 1.0.0 (2025-12-07)
- Initial release
- OWASP Top 10 testing
- Security headers analysis
- SSL/TLS configuration checks
- Input validation testing
- Authentication & session analysis
- Markdown report generation

---

**Remember**: This tool is for authorized internal security testing only. Always obtain proper authorization before scanning any systems.
