# Misconfiguration Scanner

**Advanced Security Misconfiguration Detection Tool**


## 🎯 **Haqqında**

**Misconfiguration Scanner** - Web server, SSL/TLS, Database, Cloud, Container və Network konfiqurasiyalarında olan security misconfiguration-ləri avtomatik aşkarlayan Python tool-u..

## ⚡ **Xüsusiyyətlər**

 **Web Server Scanning**
- Server version disclosure
- Missing security headers
- Directory listing enabled
- CORS misconfigurations
- phpinfo() exposure
- Default credentials

 **SSL/TLS Scanning**  
- Weak protocols (SSLv3, TLSv1.0, TLSv1.1)
- Expired certificates
- Weak cipher suites
- Certificate issues

 **Network Scanning**
- Open ports detection
- Dangerous services (FTP, Telnet, SMB, RDP)
- Database exposure
- Unauthenticated services


 **Sensitive Data Exposure**
- .git folder exposure
- Backup files (.bak, .old, .zip, .sql)
- Configuration files
- Environment files

 **Container & Orchestration**
- Docker daemon exposure
- Kubernetes API exposure
- Unauthenticated access

 **Reporting**
- HTML report generation
- Severity-based classification
- Remediation suggestions
- Evidence documentation

## 🔧 **Quraşdırma**

### Tələb olunanlar
- Python 3.7+
- pip package manager

### Addım 1: Repository-ni klonlayın
```bash
git clone https://github.com/ech0void/misconfiguration-scanner.git
cd misconfiguration-scanner
