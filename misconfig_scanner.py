#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import ssl
import requests
import json
from datetime import datetime
import concurrent.futures
import ipaddress
import re
from urllib.parse import urlparse
import urllib3

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class MisconfigurationScanner:
    def __init__(self):
        self.vulnerabilities = []
        self.targets = []
        self.results = {
            'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'targets': [],
            'findings': [],
            'summary': {
                'critical': 0,
                'high': 0,
                'medium': 0,
                'low': 0,
                'info': 0
            }
        }
        
    def print_banner(self):
        banner = """
â•”â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
â•‘                                                                                                  â•‘
â•‘     MISCONFIGURATION SCANNER v1.0                                                               â•‘        by
â•‘     Security Misconfiguration Detection Tool                                                    â•‘    ech0void
â•‘                                                                                                  â•‘
â•šâ•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
        """
        print(banner)
        
    def scan_web_server(self, url):
        """Web server misconfigurations scanner"""
        print(f"[*] Scanning web server: {url}")
        findings = []
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            response = requests.get(url, headers=headers, timeout=10, verify=False, allow_redirects=True)
            
            # 1. Server header yoxlamasi
            server_header = response.headers.get('Server', '')
            if server_header:
                findings.append({
                    'type': 'Information Disclosure',
                    'subtype': 'Server Version',
                    'severity': 'medium',
                    'description': f'Server version disclosed: {server_header}',
                    'remediation': 'Hide server version in headers',
                    'evidence': server_header
                })
                self.results['summary']['medium'] += 1
            
            # 2. Security headers yoxlamasi
            security_headers = {
                'X-Frame-Options': 'Clickjacking protection missing',
                'X-XSS-Protection': 'XSS protection not enabled',
                'X-Content-Type-Options': 'MIME sniffing protection missing',
                'Content-Security-Policy': 'CSP header missing',
                'Strict-Transport-Security': 'HSTS not implemented',
                'Referrer-Policy': 'Referrer policy missing'
            }
            
            for header, desc in security_headers.items():
                if header not in response.headers:
                    findings.append({
                        'type': 'Missing Security Header',
                        'subtype': header,
                        'severity': 'low',
                        'description': desc,
                        'remediation': f'Add {header} header',
                        'evidence': 'Header not present'
                    })
                    self.results['summary']['low'] += 1
            
            # 3. Directory listing yoxlamasi
            test_dirs = ['/images/', '/css/', '/uploads/', '/backup/', '/admin/']
            for directory in test_dirs:
                try:
                    dir_url = url.rstrip('/') + directory
                    dir_response = requests.get(dir_url, timeout=5, verify=False)
                    if 'Index of /' in dir_response.text:
                        findings.append({
                            'type': 'Directory Listing',
                            'subtype': 'Directory Indexing',
                            'severity': 'medium',
                            'description': f'Directory listing enabled: {directory}',
                            'remediation': 'Disable directory indexing',
                            'evidence': 'Index of / found in response'
                        })
                        self.results['summary']['medium'] += 1
                except:
                    pass
            
            # 4. CORS misconfiguration
            origin = 'https://evil.com'
            cors_response = requests.get(url, headers={'Origin': origin}, timeout=5, verify=False)
            if cors_response.headers.get('Access-Control-Allow-Origin') == '*':
                findings.append({
                    'type': 'CORS Misconfiguration',
                    'subtype': 'Wildcard Origin',
                    'severity': 'high',
                    'description': 'CORS allows all origins (*)',
                    'remediation': 'Restrict CORS to specific domains',
                    'evidence': 'Access-Control-Allow-Origin: *'
                })
                self.results['summary']['high'] += 1
                
        except Exception as e:
            findings.append({
                'type': 'Connection Error',
                'subtype': 'Scan Failed',
                'severity': 'info',
                'description': f'Could not scan web server: {str(e)}',
                'remediation': 'Check if target is reachable',
                'evidence': str(e)
            })
            self.results['summary']['info'] += 1
            
        return findings
    
    def scan_ssl_tls(self, hostname, port=443):
        """SSL/TLS misconfiguration scanner"""
        print(f"[*] Scanning SSL/TLS: {hostname}:{port}")
        findings = []
        
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    
                    ssl_version = ssock.version()
                    weak_versions = ['TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2']
                    
                    if ssl_version in weak_versions:
                        findings.append({
                            'type': 'Weak SSL/TLS Version',
                            'subtype': 'Outdated Protocol',
                            'severity': 'high',
                            'description': f'Using outdated {ssl_version}',
                            'remediation': 'Disable weak protocols, use TLSv1.2 or higher',
                            'evidence': f'Protocol: {ssl_version}'
                        })
                        self.results['summary']['high'] += 1
                    
                    cert = ssock.getpeercert()
                    if cert:
                        not_after = cert.get('notAfter', '')
                        if not_after:
                            try:
                                expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                                if expiry_date < datetime.now():
                                    findings.append({
                                        'type': 'Expired Certificate',
                                        'subtype': 'SSL Certificate',
                                        'severity': 'critical',
                                        'description': 'SSL certificate has expired',
                                        'remediation': 'Renew SSL certificate immediately',
                                        'evidence': f'Expired: {not_after}'
                                    })
                                    self.results['summary']['critical'] += 1
                            except:
                                pass
                    
                    cipher = ssock.cipher()
                    if cipher and ('RC4' in cipher[0] or 'DES' in cipher[0] or 'MD5' in cipher[0]):
                        findings.append({
                            'type': 'Weak Cipher Suite',
                            'subtype': 'Cryptography',
                            'severity': 'high',
                            'description': f'Weak cipher in use: {cipher[0]}',
                            'remediation': 'Disable weak ciphers',
                            'evidence': cipher[0]
                        })
                        self.results['summary']['high'] += 1
                        
        except Exception as e:
            findings.append({
                'type': 'SSL/TLS Error',
                'subtype': 'Connection Failed',
                'severity': 'info',
                'description': f'Could not scan SSL/TLS: {str(e)}',
                'remediation': 'Check if SSL/TLS is enabled',
                'evidence': str(e)
            })
            self.results['summary']['info'] += 1
            
        return findings
    
    def scan_ports(self, hostname):
        """Common port scanner for misconfigured services"""
        print(f"[*] Scanning common ports: {hostname}")
        findings = []
        
        common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            27017: 'MongoDB',
            6379: 'Redis',
            9200: 'Elasticsearch',
            11211: 'Memcached'
        }
        
        dangerous_services = [21, 23, 445, 3389]
        
        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((hostname, port))
                
                if result == 0:
                    severity = 'high' if port in dangerous_services else 'medium'
                    
                    findings.append({
                        'type': 'Open Port',
                        'subtype': service,
                        'severity': severity,
                        'description': f'{service} service running on port {port}',
                        'remediation': f'Close port {port} if not needed, implement firewall rules',
                        'evidence': f'Port {port} is open'
                    })
                    
                    if severity == 'high':
                        self.results['summary']['high'] += 1
                    else:
                        self.results['summary']['medium'] += 1
                        
                sock.close()
                
            except:
                pass
                
        return findings
    
    def scan_cloud_headers(self, url):
        """Cloud service misconfiguration scanner"""
        print(f"[*] Scanning cloud headers: {url}")
        findings = []
        
        try:
            response = requests.get(url, timeout=10, verify=False)
            headers = response.headers
            
            if 'x-amz-version-id' in headers or 'x-amz-request-id' in headers:
                if 'x-amz-bucket-region' in headers:
                    findings.append({
                        'type': 'AWS S3 Exposure',
                        'subtype': 'Cloud Storage',
                        'severity': 'critical',
                        'description': 'S3 bucket is publicly accessible',
                        'remediation': 'Restrict S3 bucket permissions, block public access',
                        'evidence': 'AWS headers detected'
                    })
                    self.results['summary']['critical'] += 1
            
            if 'x-ms-request-id' in headers or 'x-ms-version' in headers:
                findings.append({
                    'type': 'Azure Storage Exposure',
                    'subtype': 'Cloud Storage',
                    'severity': 'critical',
                    'description': 'Azure storage container is publicly accessible',
                    'remediation': 'Restrict container access, enable firewall',
                    'evidence': 'Azure headers detected'
                })
                self.results['summary']['critical'] += 1
                
        except:
            pass
            
        return findings
    
    def scan_git_exposure(self, url):
        """Exposed .git folder scanner"""
        print(f"[*] Scanning .git exposure: {url}")
        findings = []
        
        try:
            git_url = url.rstrip('/') + '/.git/config'
            response = requests.get(git_url, timeout=5, verify=False)
            
            if response.status_code == 200 and '[core]' in response.text:
                findings.append({
                    'type': 'Git Repository Exposure',
                    'subtype': 'Source Code Leak',
                    'severity': 'critical',
                    'description': '.git folder is publicly accessible',
                    'remediation': 'Remove .git folder from web root, add to .htaccess',
                    'evidence': '.git/config file accessible'
                })
                self.results['summary']['critical'] += 1
        except:
            pass
            
        return findings
    
    def scan_backup_files(self, url):
        """Backup file exposure scanner"""
        print(f"[*] Scanning backup files: {url}")
        findings = []
        
        backup_extensions = ['.bak', '.backup', '.old', '.zip', '.tar', '.gz', '.sql', '.db']
        backup_files = ['backup', 'database', 'db', 'wp-config', 'config', 'env', 'credentials']
        
        for file in backup_files:
            for ext in backup_extensions:
                try:
                    file_url = f"{url.rstrip('/')}/{file}{ext}"
                    response = requests.head(file_url, timeout=3, verify=False)
                    
                    if response.status_code == 200:
                        findings.append({
                            'type': 'Backup File Exposure',
                            'subtype': 'Sensitive Data',
                            'severity': 'critical',
                            'description': f'Backup file accessible: {file}{ext}',
                            'remediation': 'Remove backup files from web root',
                            'evidence': f'{file}{ext} exists'
                        })
                        self.results['summary']['critical'] += 1
                except:
                    pass
                    
        return findings
    
    def scan_php_info(self, url):
        """phpinfo() exposure scanner"""
        print(f"[*] Scanning phpinfo: {url}")
        findings = []
        
        phpinfo_paths = ['/phpinfo.php', '/info.php', '/test.php', '/php.php', '/info/']
        
        for path in phpinfo_paths:
            try:
                info_url = url.rstrip('/') + path
                response = requests.get(info_url, timeout=5, verify=False)
                
                if 'phpinfo()' in response.text and 'PHP Version' in response.text:
                    findings.append({
                        'type': 'PHP Information Disclosure',
                        'subtype': 'phpinfo() Exposure',
                        'severity': 'high',
                        'description': f'phpinfo() file accessible: {path}',
                        'remediation': 'Remove phpinfo() files from production',
                        'evidence': 'PHP configuration exposed'
                    })
                    self.results['summary']['high'] += 1
            except:
                pass
                
        return findings
    
    def scan_default_credentials(self, url):
        """Default credentials test"""
        print(f"[*] Testing default credentials: {url}")
        findings = []
        
        admin_paths = ['/admin', '/administrator', '/wp-admin', '/phpmyadmin', '/manager']
        
        for path in admin_paths:
            try:
                login_url = url.rstrip('/') + path
                response = requests.get(login_url, timeout=5, verify=False)
                
                if response.status_code == 200:
                    findings.append({
                        'type': 'Default Credentials Possible',
                        'subtype': 'Authentication',
                        'severity': 'critical',
                        'description': f'Admin panel accessible at {path}, default credentials possible',
                        'remediation': 'Change default credentials, implement strong passwords',
                        'evidence': f'Admin interface accessible'
                    })
                    self.results['summary']['critical'] += 1
            except:
                pass
                    
        return findings
    
    def scan_database_exposure(self, hostname):
        """Database misconfiguration scanner"""
        print(f"[*] Scanning database exposure: {hostname}")
        findings = []
        
        databases = {
            27017: 'MongoDB - No authentication',
            3306: 'MySQL - Exposed port',
            5432: 'PostgreSQL - Exposed port',
            6379: 'Redis - No authentication',
            9200: 'Elasticsearch - No authentication'
        }
        
        for port, description in databases.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((hostname, port))
                
                if result == 0:
                    findings.append({
                        'type': 'Database Exposure',
                        'subtype': 'Unauthorized Access',
                        'severity': 'critical',
                        'description': f'{description} on port {port}',
                        'remediation': f'Bind to localhost only, enable authentication, use firewall',
                        'evidence': f'Port {port} open'
                    })
                    self.results['summary']['critical'] += 1
                sock.close()
            except:
                pass
                
        return findings
    
    def scan_docker_socket(self, hostname):
        """Docker daemon exposure scanner"""
        print(f"[*] Scanning Docker socket: {hostname}")
        findings = []
        
        docker_ports = [2375, 2376, 4243]
        
        for port in docker_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((hostname, port))
                
                if result == 0:
                    findings.append({
                        'type': 'Docker Daemon Exposure',
                        'subtype': 'Container Escape',
                        'severity': 'critical',
                        'description': f'Docker daemon exposed on port {port}',
                        'remediation': 'Do not expose Docker socket, use TLS authentication',
                        'evidence': f'Port {port} open'
                    })
                    self.results['summary']['critical'] += 1
                sock.close()
            except:
                pass
                
        return findings
    
    def scan_kubernetes_api(self, hostname):
        """Kubernetes API exposure scanner"""
        print(f"[*] Scanning Kubernetes API: {hostname}")
        findings = []
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((hostname, 6443))
            
            if result == 0:
                try:
                    k8s_url = f"https://{hostname}:6443/api/v1/namespaces"
                    response = requests.get(k8s_url, verify=False, timeout=5)
                    
                    if response.status_code == 200:
                        findings.append({
                            'type': 'Kubernetes API Exposure',
                            'subtype': 'Unauthenticated Access',
                            'severity': 'critical',
                            'description': 'Kubernetes API accessible without authentication',
                            'remediation': 'Enable authentication, implement RBAC, use network policies',
                            'evidence': 'API accessible on port 6443'
                        })
                        self.results['summary']['critical'] += 1
                except:
                    pass
            sock.close()
        except:
            pass
            
        return findings
    
    def scan_target(self, target):
        """Complete scan for a single target"""
        print(f"\n[+] Scanning target: {target}")
        
        all_findings = []
        
        if not target.startswith(('http://', 'https://')):
            target = 'http://' + target
            
        parsed = urlparse(target)
        hostname = parsed.hostname or target
        
        all_findings.extend(self.scan_web_server(target))
        all_findings.extend(self.scan_ssl_tls(hostname, 443))
        all_findings.extend(self.scan_ports(hostname))
        all_findings.extend(self.scan_cloud_headers(target))
        all_findings.extend(self.scan_git_exposure(target))
        all_findings.extend(self.scan_backup_files(target))
        all_findings.extend(self.scan_php_info(target))
        all_findings.extend(self.scan_default_credentials(target))
        all_findings.extend(self.scan_database_exposure(hostname))
        all_findings.extend(self.scan_docker_socket(hostname))
        all_findings.extend(self.scan_kubernetes_api(hostname))
        
        return {
            'target': target,
            'hostname': hostname,
            'findings': all_findings,
            'total_findings': len(all_findings)
        }
    
    def get_severity_color(self, severity):
        colors = {
            'critical': '#dc3545',
            'high': '#fd7e14',
            'medium': '#ffc107',
            'low': '#28a745',
            'info': '#17a2b8'
        }
        return colors.get(severity, '#6c757d')
    
    def generate_report(self, output_file='scan_report.html'):
        """Generate HTML report"""
        print(f"\n[*] Generating report: {output_file}")
        
        html_template = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Misconfiguration Scanner Report</title>
            <meta charset="UTF-8">
            <style>
                body {{ 
                    font-family: Arial, sans-serif; 
                    margin: 20px; 
                    background: #f5f5f5; 
                }}
                .container {{ 
                    max-width: 1200px; 
                    margin: 0 auto; 
                    background: white; 
                    padding: 20px; 
                    border-radius: 10px; 
                    box-shadow: 0 0 10px rgba(0,0,0,0.1); 
                }}
                h1 {{ 
                    color: #333; 
                    border-bottom: 2px solid #333; 
                    padding-bottom: 10px; 
                }}
                h2 {{ 
                    color: #666; 
                    margin-top: 30px; 
                }}
                .summary {{ 
                    display: flex; 
                    justify-content: space-around; 
                    margin: 20px 0; 
                    flex-wrap: wrap; 
                }}
                .stat {{ 
                    padding: 20px; 
                    border-radius: 5px; 
                    color: white; 
                    text-align: center; 
                    min-width: 100px; 
                }}
                .critical {{ background: #dc3545; }}
                .high {{ background: #fd7e14; }}
                .medium {{ background: #ffc107; color: black; }}
                .low {{ background: #28a745; }}
                .info {{ background: #17a2b8; }}
                .finding {{ 
                    border-left: 5px solid; 
                    margin: 10px 0; 
                    padding: 15px; 
                    background: #f8f9fa; 
                    border-radius: 5px; 
                }}
                .finding.critical {{ border-left-color: #dc3545; }}
                .finding.high {{ border-left-color: #fd7e14; }}
                .finding.medium {{ border-left-color: #ffc107; }}
                .finding.low {{ border-left-color: #28a745; }}
                .finding.info {{ border-left-color: #17a2b8; }}
                .severity {{ 
                    display: inline-block; 
                    padding: 3px 8px; 
                    border-radius: 3px; 
                    color: white; 
                    font-size: 12px; 
                    font-weight: bold; 
                }}
                .evidence {{ 
                    background: #e9ecef; 
                    padding: 10px; 
                    border-radius: 3px; 
                    font-family: monospace; 
                    margin-top: 10px; 
                }}
                .timestamp {{ 
                    color: #999; 
                    font-size: 14px; 
                    margin-bottom: 20px; 
                }}
                table {{ 
                    width: 100%; 
                    border-collapse: collapse; 
                    margin: 20px 0; 
                }}
                th, td {{ 
                    padding: 10px; 
                    text-align: left; 
                    border-bottom: 1px solid #ddd; 
                }}
                th {{ 
                    background: #f2f2f2; 
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>ðŸ”’ Misconfiguration Scanner Report</h1>
                <div class="timestamp">Scan Date: {scan_date}</div>
                
                <div class="summary">
                    <div class="stat critical">Critical<br>{critical}</div>
                    <div class="stat high">High<br>{high}</div>
                    <div class="stat medium">Medium<br>{medium}</div>
                    <div class="stat low">Low<br>{low}</div>
                    <div class="stat info">Info<br>{info}</div>
                </div>
                
                <h2>ðŸ“‹ Scan Summary</h2>
                <table>
                    <tr>
                        <th>Target</th>
                        <th>Critical</th>
                        <th>High</th>
                        <th>Medium</th>
                        <th>Low</th>
                        <th>Info</th>
                        <th>Total</th>
                    </tr>
                    {summary_rows}
                </table>
                
                <h2>ðŸ” Detailed Findings</h2>
                {findings_html}
                
                <h2>âš ï¸ Critical & High Severity Findings</h2>
                {critical_findings}
                
                <h2>ðŸ›¡ï¸ Remediation Summary</h2>
                {remediation}
                
                <div style="margin-top: 40px; text-align: center; color: #999;">
                    <p>Generated by Misconfiguration Scanner v1.0</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        summary_rows = ""
        
        for target_data in self.results['targets']:
            target_findings = target_data['findings']
            critical = len([f for f in target_findings if f['severity'] == 'critical'])
            high = len([f for f in target_findings if f['severity'] == 'high'])
            medium = len([f for f in target_findings if f['severity'] == 'medium'])
            low = len([f for f in target_findings if f['severity'] == 'low'])
            info = len([f for f in target_findings if f['severity'] == 'info'])
            
            summary_rows += f"""
            <tr>
                <td>{target_data['target']}</td>
                <td>{critical}</td>
                <td>{high}</td>
                <td>{medium}</td>
                <td>{low}</td>
                <td>{info}</td>
                <td>{len(target_findings)}</td>
            </tr>
            """
        
        findings_html = ""
        critical_findings = ""
        
        for target_data in self.results['targets']:
            findings_html += f"<h3>Target: {target_data['target']}</h3>"
            
            for finding in target_data['findings']:
                severity = finding['severity']
                color = self.get_severity_color(severity)
                
                findings_html += f"""
                <div class="finding {severity}">
                    <span class="severity" style="background: {color};">{severity.upper()}</span>
                    <h4>{finding['type']} - {finding['subtype']}</h4>
                    <p><strong>Description:</strong> {finding['description']}</p>
                    <p><strong>Remediation:</strong> {finding['remediation']}</p>
                    <div class="evidence">
                        <strong>Evidence:</strong> {finding['evidence']}
                    </div>
                </div>
                """
                
                if severity in ['critical', 'high']:
                    critical_findings += f"""
                    <div class="finding {severity}">
                        <span class="severity" style="background: {color};">{severity.upper()}</span>
                        <h4>{target_data['target']} - {finding['type']}</h4>
                        <p><strong>Description:</strong> {finding['description']}</p>
                        <p><strong>Remediation:</strong> {finding['remediation']}</p>
                    </div>
                    """
        
        if not critical_findings:
            critical_findings = "<p>No critical or high severity findings</p>"
        
        remediation = """
        <ul>
            <li><strong>Immediate Actions:</strong> Fix all Critical severity findings first</li>
            <li><strong>Web Server:</strong> Hide version info, add security headers, disable directory listing</li>
            <li><strong>SSL/TLS:</strong> Use TLSv1.2+, disable weak ciphers, renew expired certificates</li>
            <li><strong>Cloud Services:</strong> Block public access, enable authentication</li>
            <li><strong>Sensitive Data:</strong> Remove .git folders, backup files, phpinfo() from web root</li>
            <li><strong>Network:</strong> Close unused ports, implement firewall rules</li>
        </ul>
        """
        
        html_content = html_template.format(
            scan_date=self.results['scan_date'],
            critical=self.results['summary']['critical'],
            high=self.results['summary']['high'],
            medium=self.results['summary']['medium'],
            low=self.results['summary']['low'],
            info=self.results['summary']['info'],
            summary_rows=summary_rows,
            findings_html=findings_html,
            critical_findings=critical_findings,
            remediation=remediation
        )
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"[+] Report saved to: {output_file}")
        
        try:
            import webbrowser
            webbrowser.open(f'file://{os.path.abspath(output_file)}')
        except:
            pass
    
    def run(self):
        """Main execution function"""
        self.print_banner()
        
        print("\nðŸ“ Misconfiguration Scanner")
        print("=" * 50)
        
        print("\nTarget daxil edin:")
        print("1. Fayl-dan oxu (targets.txt)")
        print("2. Manual daxiletme")
        
        choice = input("\nSecim (1/2): ").strip()
        
        targets = []
        
        if choice == '1':
            try:
                with open('targets.txt', 'r') as f:
                    targets = [line.strip() for line in f if line.strip()]
                print(f"[+] {len(targets)} target fayldan yuklendi")
            except FileNotFoundError:
                print("[!] targets.txt fayli tapilmadi")
                return
        else:
            print("\nTargetleri daxil edin (her setirde bir, bosh setir ile bitir):")
            while True:
                target = input().strip()
                if not target:
                    break
                targets.append(target)
        
        if not targets:
            print("[!] Hec bir target daxil edilmedi")
            return
        
        print(f"\n[+] {len(targets)} target scan edilir...")
        
        for target in targets:
            result = self.scan_target(target)
            self.results['targets'].append(result)
            
            for finding in result['findings']:
                self.results['summary'][finding['severity']] += 1
        
        self.generate_report()
        
        print("\n" + "=" * 50)
        print("ðŸ“Š SCAN SUMMARY")
        print("=" * 50)
        print(f"Total Targets: {len(targets)}")
        print(f"Critical: {self.results['summary']['critical']}")
        print(f"High: {self.results['summary']['high']}")
        print(f"Medium: {self.results['summary']['medium']}")
        print(f"Low: {self.results['summary']['low']}")
        print(f"Info: {self.results['summary']['info']}")
        print("=" * 50)
        
        print("\nâœ… Scan tamamlandi!")
        print("ðŸ“„ Report: scan_report.html")

def main():
    import os
    scanner = MisconfigurationScanner()
    scanner.run()

if __name__ == "__main__":
    main()
