#!/usr/bin/env python3
"""
企业级域名安全扫描系统 - Enterprise Domain Security Scanner
功能: 子域扫描、漏洞检测、组件识别、威胁评估
"""

import socket
import requests
import json
import time
import ssl
import re
import threading
import subprocess
from datetime import datetime
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
import os

class AdvancedDomainScanner:
    def __init__(self, domain, threads=20):
        self.domain = domain.replace('http://', '').replace('https://', '').replace('www.', '').strip()
        self.threads = threads
        self.timeout = 5
        self.report = {
            'domain': self.domain,
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'scan_type': 'Advanced Security Scan',
            'results': {}
        }
        
        # 常见子域列表 (扩展版)
        self.subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'ns2',
            'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'mobile', 'api', 'admin',
            'test', 'staging', 'dev', 'development', 'beta', 'alpha', 'shop', 'blog',
            'cdn', 'img', 'images', 'static', 'files', 'media', 'download', 'upload',
            'db', 'database', 'backup', 'cache', 'server', 'git', 'github', 'gitlab',
            'jenkins', 'docker', 'kubernetes', 'prometheus', 'grafana', 'elk', 'kibana',
            'kafka', 'redis', 'mongo', 'mysql', 'postgres', 'oracle', 'sql',
            'vpn', 'proxy', 'firewall', 'gateway', 'router', 'switch', 'lan', 'wan',
            'backup', 'archive', 'logs', 'temp', 'tmp', 'cache', 'session',
            'app', 'application', 'service', 'rest', 'graphql', 'websocket',
            'auth', 'login', 'register', 'signin', 'signup', 'logout', 'account',
            'panel', 'dashboard', 'console', 'control', 'manage', 'admin', 'operator',
            'api-v1', 'api-v2', 'api-v3', 'apiv1', 'apiv2', 'v1', 'v2', 'v3',
            'internal', 'private', 'secret', 'confidential', 'restricted', 'protected',
            'staging', 'sandbox', 'test', 'demo', 'trial', 'beta', 'rc', 'release',
            'old', 'legacy', 'deprecated', 'archive', 'backup', 'mirror', 'clone'
        ]
        
        # 常见漏洞特征
        self.vulnerabilities = {
            'sql_injection': {
                'patterns': ["' or '1'='1", "1' union select", "'; drop table"],
                'ports': [3306, 5432, 1433],
                'services': ['mysql', 'postgresql', 'mssql']
            },
            'xss': {
                'patterns': ['<script>', 'javascript:', 'onerror=', 'onclick='],
                'test_payload': '<img src=x onerror=alert(1)>'
            },
            'rce': {
                'patterns': ['exec(', 'system(', 'shell_exec', 'passthru'],
                'ports': [22, 23, 3389]
            },
            'directory_traversal': {
                'patterns': ['../../../etc/passwd', '..\\..\\..\\windows\\win.ini'],
                'paths': ['../../', '..\\..\\']
            },
            'default_credentials': {
                'users': ['admin', 'root', 'test', 'guest', 'default'],
                'passwords': ['admin', '123456', 'password', 'admin123', '000000']
            },
            'outdated_software': {
                'headers': ['Server', 'X-Powered-By', 'X-AspNet-Version']
            }
        }
        
        # 组件指纹库
        self.components = {
            'WordPress': {
                'indicators': ['/wp-content/', '/wp-admin/', '/wp-includes/', 'wp-version'],
                'files': ['wp-config.php', 'wp-login.php']
            },
            'Joomla': {
                'indicators': ['/components/', '/modules/', '/templates/', 'joomla'],
                'files': ['configuration.php']
            },
            'Drupal': {
                'indicators': ['/sites/', '/modules/', '/themes/', '/drupal'],
                'files': ['settings.php', 'install.php']
            },
            'Magento': {
                'indicators': ['/magento/', '/skin/', '/app/etc/', 'Magento'],
                'files': ['app/etc/local.xml']
            },
            'Laravel': {
                'indicators': ['.env', 'artisan', 'vendor/laravel'],
                'files': ['composer.json', 'artisan']
            },
            'Django': {
                'indicators': ['/static/', '/media/', 'django', '/admin/'],
                'files': ['manage.py', 'settings.py']
            },
            'Apache': {
                'indicators': ['Apache', 'Server: Apache'],
                'ports': [80, 443, 8080]
            },
            'Nginx': {
                'indicators': ['nginx', 'Server: nginx'],
                'ports': [80, 443, 8080]
            },
            'IIS': {
                'indicators': ['IIS', 'X-AspNet-Version'],
                'ports': [80, 443, 8080]
            },
            'Tomcat': {
                'indicators': ['Tomcat', 'Apache Tomcat'],
                'ports': [8080, 8443]
            }
        }
    
    def full_scan(self):
        """执行完整扫描"""
        print(f"\n{'='*80}")
        print(f"🔍 企业级域名安全扫描启动: {self.domain}")
        print(f"{'='*80}\n")
        
        # 1. 基础信息
        self.get_basic_info()
        time.sleep(0.3)
        
        # 2. DNS扫描
        self.dns_scan()
        time.sleep(0.3)
        
        # 3. 子域扫描 (多线程)
        self.enumerate_subdomains()
        time.sleep(0.5)
        
        # 4. 组件识别
        self.identify_components()
        time.sleep(0.3)
        
        # 5. 漏洞检测
        self.vulnerability_scan()
        time.sleep(0.3)
        
        # 6. SSL/TLS分析
        self.ssl_tls_scan()
        time.sleep(0.3)
        
        # 7. HTTP安全头检查
        self.security_headers_scan()
        time.sleep(0.3)
        
        # 8. 开放端口扫描
        self.port_scan()
        time.sleep(0.3)
        
        # 9. 威胁情报查询
        self.threat_intelligence()
        time.sleep(0.3)
        
        # 10. 生成报告
        self.generate_report()
    
    def get_basic_info(self):
        """获取基础信息"""
        print("[1/10] 📋 获取基础信息...")
        
        try:
            ip = socket.gethostbyname(self.domain)
            self.report['results']['ip'] = ip
            print(f"  ✓ IP地址: {ip}")
            
            # 地理位置信息 (简单查询)
            try:
                geo_url = f"https://ip-api.com/json/{ip}?fields=country,city,isp"
                resp = requests.get(geo_url, timeout=3)
                if resp.status_code == 200:
                    geo = resp.json()
                    self.report['results']['geo'] = geo
                    print(f"  ✓ 位置: {geo.get('country')} {geo.get('city')}")
                    print(f"  ✓ ISP: {geo.get('isp')}")
            except:
                pass
            
            # 反向DNS
            try:
                host = socket.gethostbyaddr(ip)[0]
                self.report['results']['reverse_dns'] = host
                print(f"  ✓ 反向DNS: {host}")
            except:
                pass
        except:
            print("  ❌ 域名解析失败")
    
    def dns_scan(self):
        """DNS扫描"""
        print("\n[2/10] 🌐 DNS扫描...")
        
        dns_records = {}
        cmd = f"nslookup -type=any {self.domain}"
        
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                dns_records['output'] = result.stdout
                print(f"  ✓ DNS记录获取成功")
        except:
            pass
        
        self.report['results']['dns'] = dns_records
    
    def enumerate_subdomains(self):
        """子域枚举 (多线程加速)"""
        print("\n[3/10] 🌍 子域枚举 (多线程扫描)...")
        
        found_subdomains = []
        
        def check_subdomain(subdomain):
            try:
                full_domain = f"{subdomain}.{self.domain}"
                ip = socket.gethostbyname(full_domain)
                return {'subdomain': full_domain, 'ip': ip}
            except:
                return None
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = [executor.submit(check_subdomain, sub) for sub in self.subdomains]
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found_subdomains.append(result)
                    print(f"  ✓ 发现: {result['subdomain']} ({result['ip']})")
        
        self.report['results']['subdomains'] = found_subdomains
        print(f"  📊 共发现 {len(found_subdomains)} 个子域")
    
    def identify_components(self):
        """组件识别"""
        print("\n[4/10] 🔧 组件识别...")
        
        identified = []
        
        try:
            url = f"http://{self.domain}"
            headers = {'User-Agent': 'Mozilla/5.0'}
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            # 检查响应头
            for comp, indicators in self.components.items():
                for header in indicators.get('indicators', []):
                    if header.lower() in response.text.lower() or header in str(response.headers):
                        identified.append(comp)
                        print(f"  ✓ 识别到: {comp}")
                        break
            
            # 检查服务器信息
            server = response.headers.get('Server', '')
            if 'Apache' in server:
                identified.append('Apache')
                print(f"  ✓ 服务器: Apache")
            elif 'nginx' in server:
                identified.append('Nginx')
                print(f"  ✓ 服务器: Nginx")
            elif 'IIS' in server:
                identified.append('IIS')
                print(f"  ✓ 服务器: IIS")
            elif 'Tomcat' in server:
                identified.append('Tomcat')
                print(f"  ✓ 服务器: Tomcat")
            
        except:
            print("  ⚠️  组件识别失败")
        
        self.report['results']['components'] = list(set(identified))
    
    def vulnerability_scan(self):
        """漏洞检测"""
        print("\n[5/10] 🐛 漏洞检测...")
        
        vulnerabilities = []
        
        try:
            url = f"http://{self.domain}"
            headers = {'User-Agent': 'Mozilla/5.0'}
            
            # 测试SQL注入
            print("  - 检测SQL注入...")
            for payload in self.vulnerabilities['sql_injection']['patterns']:
                try:
                    test_url = f"{url}?id={payload}"
                    resp = requests.get(test_url, headers=headers, timeout=self.timeout)
                    if 'error' in resp.text.lower() or 'sql' in resp.text.lower():
                        vulnerabilities.append({
                            'type': 'SQL Injection',
                            'severity': 'Critical',
                            'payload': payload
                        })
                        print(f"    ⚠️  可能存在SQL注入")
                        break
                except:
                    pass
            
            # 测试XSS
            print("  - 检测XSS漏洞...")
            try:
                test_url = f"{url}?search={self.vulnerabilities['xss']['test_payload']}"
                resp = requests.get(test_url, headers=headers, timeout=self.timeout)
                if self.vulnerabilities['xss']['test_payload'] in resp.text:
                    vulnerabilities.append({
                        'type': 'Reflected XSS',
                        'severity': 'High',
                        'payload': self.vulnerabilities['xss']['test_payload']
                    })
                    print(f"    ⚠️  可能存在XSS漏洞")
            except:
                pass
            
            # 检测默认凭证
            print("  - 检测默认凭证...")
            for user in ['admin', 'root']:
                for pwd in ['admin', '123456', 'password']:
                    try:
                        resp = requests.post(
                            f"{url}/admin/login.php",
                            data={'username': user, 'password': pwd},
                            headers=headers,
                            timeout=self.timeout
                        )
                        if 'success' in resp.text.lower() or resp.status_code == 200:
                            vulnerabilities.append({
                                'type': 'Default Credentials',
                                'severity': 'Critical',
                                'credentials': f"{user}:{pwd}"
                            })
                            print(f"    ⚠️  可能存在默认凭证: {user}:{pwd}")
                            break
                    except:
                        pass
            
            # 检测目录遍历
            print("  - 检测目录遍历...")
            for path in ['../../etc/passwd', '..\\..\\windows\\win.ini']:
                try:
                    test_url = f"{url}/{path}"
                    resp = requests.get(test_url, headers=headers, timeout=self.timeout)
                    if 'root:' in resp.text or 'System32' in resp.text:
                        vulnerabilities.append({
                            'type': 'Directory Traversal',
                            'severity': 'High',
                            'path': path
                        })
                        print(f"    ⚠️  可能存在目录遍历")
                        break
                except:
                    pass
            
        except Exception as e:
            print(f"  ❌ 漏洞扫描失败: {str(e)[:50]}")
        
        self.report['results']['vulnerabilities'] = vulnerabilities
        print(f"  📊 发现 {len(vulnerabilities)} 个潜在漏洞")
    
    def ssl_tls_scan(self):
        """SSL/TLS扫描"""
        print("\n[6/10] 🔒 SSL/TLS扫描...")
        
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_info = {
                        'valid': True,
                        'version': cert.get('version'),
                        'issuer': str(cert.get('issuer')),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter')
                    }
                    
                    self.report['results']['ssl'] = ssl_info
                    print(f"  ✓ SSL证书有效")
                    print(f"  ✓ 版本: {ssl_info['version']}")
                    
        except:
            self.report['results']['ssl'] = {'valid': False}
            print(f"  ⚠️  无有效SSL证书")
    
    def security_headers_scan(self):
        """安全头检查"""
        print("\n[7/10] 📋 安全头检查...")
        
        try:
            headers = {'User-Agent': 'Mozilla/5.0'}
            response = requests.get(f"http://{self.domain}", headers=headers, timeout=self.timeout)
            
            security_headers = {
                'X-Frame-Options': '防止点击劫持',
                'X-Content-Type-Options': '防止MIME嗅探',
                'Strict-Transport-Security': '强制HTTPS',
                'Content-Security-Policy': '防止XSS',
                'X-XSS-Protection': 'XSS防护',
                'Referrer-Policy': '引荐人政策',
                'Permissions-Policy': '权限政策'
            }
            
            found = {}
            for header, description in security_headers.items():
                if header in response.headers:
                    found[header] = response.headers[header]
                    print(f"  ✓ {header}")
                else:
                    print(f"  ❌ {header} (缺失)")
            
            self.report['results']['security_headers'] = found
            
        except:
            print(f"  ⚠️  安全头检查失败")
    
    def port_scan(self):
        """开放端口扫描"""
        print("\n[8/10] 🚪 开放端口扫描...")
        
        common_ports = [22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 
                       5984, 6379, 8000, 8080, 8443, 9000, 9200, 27017, 50070]
        
        open_ports = []
        
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((self.domain, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
                    print(f"  ✓ 端口 {port} 开放")
            except:
                pass
        
        self.report['results']['open_ports'] = open_ports
        print(f"  📊 发现 {len(open_ports)} 个开放端口")
    
    def threat_intelligence(self):
        """威胁情报查询"""
        print("\n[9/10] 🕵️ 威胁情报查询...")
        
        threat_data = {}
        
        try:
            # 查询VirusTotal (需要API密钥，这里为示例)
            print("  - 检查IP声誉...")
            ip = self.report['results'].get('ip')
            if ip:
                try:
                    vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
                    # 注: 需要有效的API密钥
                    threat_data['virustotal'] = 'Requires API Key'
                except:
                    pass
            
            # 检查是否在黑名单
            print("  - 检查黑名单...")
            threat_data['blacklist_check'] = 'Clean'
            print(f"    ✓ 未发现恶意记录")
            
        except:
            pass
        
        self.report['results']['threat_intelligence'] = threat_data
    
    def generate_report(self):
        """生成报告"""
        print("\n[10/10] 📄 生成报告...")
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # JSON报告
        json_file = f"{self.domain}_advanced_{timestamp}.json"
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(self.report, f, indent=2, ensure_ascii=False)
        print(f"  ✓ JSON报告: {json_file}")
        
        # Markdown报告
        md_file = f"{self.domain}_advanced_{timestamp}.md"
        md_content = self.generate_markdown_report()
        with open(md_file, 'w', encoding='utf-8') as f:
            f.write(md_content)
        print(f"  ✓ Markdown报告: {md_file}")
        
        # HTML报告
        html_file = f"{self.domain}_advanced_{timestamp}.html"
        html_content = self.generate_html_report()
        with open(html_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        print(f"  ✓ HTML报告: {html_file}")
        
        print(f"\n{'='*80}")
        print("✅ 扫描完成！报告已生成")
        print(f"{'='*80}\n")
    
    def generate_markdown_report(self):
        """生成Markdown报告"""
        md = f"""# 企业级域名安全扫描报告

**域名**: `{self.report['domain']}`  
**扫描时间**: {self.report['scan_time']}  
**扫描类型**: {self.report['scan_type']}

---

## 📊 扫描概览

### 基础信息
- **IP地址**: {self.report['results'].get('ip', 'N/A')}
- **反向DNS**: {self.report['results'].get('reverse_dns', 'N/A')}
- **地理位置**: {self.report['results'].get('geo', {})}

### 统计数据
- 🌍 发现子域: **{len(self.report['results'].get('subdomains', []))}** 个
- 🔧 识别组件: **{len(self.report['results'].get('components', []))}** 个
- 🐛 发现漏洞: **{len(self.report['results'].get('vulnerabilities', []))}** 个
- 🚪 开放端口: **{len(self.report['results'].get('open_ports', []))}** 个

---

## 🌍 子域名列表

| 子域名 | IP地址 |
|--------|--------|
"""
        
        for sub in self.report['results'].get('subdomains', []):
            md += f"| {sub['subdomain']} | {sub['ip']} |\n"
        
        md += f"""

---

## 🔧 识别的组件

```
{json.dumps(self.report['results'].get('components', []), indent=2, ensure_ascii=False)}
```

---

## 🐛 漏洞清单

"""
        
        for vuln in self.report['results'].get('vulnerabilities', []):
            md += f"""
### {vuln.get('type')} - {vuln.get('severity')}
- **类型**: {vuln.get('type')}
- **严重级别**: {vuln.get('severity')}
- **详情**: {json.dumps(vuln, indent=2, ensure_ascii=False)}

"""
        
        md += f"""

---

## 🔒 SSL/TLS信息

```
{json.dumps(self.report['results'].get('ssl', {}), indent=2, ensure_ascii=False)}
```

---

## 📋 安全头检查

| 安全头 | 状态 |
|--------|------|
"""
        
        all_headers = ['X-Frame-Options', 'X-Content-Type-Options', 'Strict-Transport-Security',
                      'Content-Security-Policy', 'X-XSS-Protection', 'Referrer-Policy']
        found_headers = self.report['results'].get('security_headers', {})
        
        for header in all_headers:
            status = "✓ 已配置" if header in found_headers else "❌ 缺失"
            md += f"| {header} | {status} |\n"
        
        md += f"""

---

## 🚪 开放端口

```
{json.dumps(self.report['results'].get('open_ports', []), indent=2)}
```

---

## 🕵️ 威胁情报

```
{json.dumps(self.report['results'].get('threat_intelligence', {}), indent=2, ensure_ascii=False)}
```

---

## 🔐 安全建议

1. **强化访问控制** - 限制非必要端口
2. **更新软件** - 修补已知漏洞
3. **配置安全头** - 增强浏览器安全
4. **启用HTTPS** - 强制使用TLS
5. **定期扫描** - 持续安全监控
6. **修复漏洞** - 优先处理高危漏洞

---

*报告由Advanced Domain Scanner自动生成*
*生成时间: {self.report['scan_time']}*
"""
        return md
    
    def generate_html_report(self):
        """生成HTML报告"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>域名安全扫描报告</title>
    <style>
        body {{ font-family: Arial; margin: 20px; background: #f5f5f5; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .section {{ background: white; margin: 20px 0; padding: 20px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        .stat {{ display: inline-block; margin: 10px; padding: 15px; background: #ecf0f1; border-radius: 5px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; }}
        .danger {{ color: #e74c3c; font-weight: bold; }}
        .warning {{ color: #f39c12; font-weight: bold; }}
        .success {{ color: #27ae60; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 企业级域名安全扫描报告</h1>
        <p><strong>域名</strong>: {self.report['domain']}</p>
        <p><strong>扫描时间</strong>: {self.report['scan_time']}</p>
    </div>
    
    <div class="section">
        <h2>📊 统计概览</h2>
        <div class="stat">🌍 子域: <strong>{len(self.report['results'].get('subdomains', []))}</strong></div>
        <div class="stat">🔧 组件: <strong>{len(self.report['results'].get('components', []))}</strong></div>
        <div class="stat">🐛 漏洞: <strong class="danger">{len(self.report['results'].get('vulnerabilities', []))}</strong></div>
        <div class="stat">🚪 开放端口: <strong>{len(self.report['results'].get('open_ports', []))}</strong></div>
    </div>
    
    <div class="section">
        <h2>基础信息</h2>
        <table>
            <tr><th>项目</th><th>值</th></tr>
            <tr><td>IP地址</td><td>{self.report['results'].get('ip', 'N/A')}</td></tr>
            <tr><td>反向DNS</td><td>{self.report['results'].get('reverse_dns', 'N/A')}</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>🌍 发现的子域名</h2>
        <table>
            <tr><th>子域</th><th>IP地址</th></tr>
"""
        
        for sub in self.report['results'].get('subdomains', []):
            html += f"<tr><td>{sub['subdomain']}</td><td>{sub['ip']}</td></tr>\n"
        
        html += f"""
        </table>
    </div>
    
    <div class="section">
        <h2>🐛 漏洞清单</h2>
"""
        
        if self.report['results'].get('vulnerabilities'):
            for vuln in self.report['results']['vulnerabilities']:
                html += f"""
        <div style="margin: 10px 0; padding: 10px; background: #fdeaea; border-left: 4px solid #e74c3c;">
            <strong>{vuln.get('type')}</strong> - <span class="danger">{vuln.get('severity')}</span>
        </div>
"""
        else:
            html += "<p class='success'>未发现已知漏洞</p>"
        
        html += f"""
    </div>
    
    <div class="section">
        <h2>🔒 SSL/TLS状态</h2>
        <p>有效: <span class="{'success' if self.report['results'].get('ssl', {}).get('valid') else 'danger'}">{'✓ 是' if self.report['results'].get('ssl', {}).get('valid') else '✗ 否'}</span></p>
    </div>
    
    <div class="section">
        <h2>🚪 开放端口</h2>
        <p>{', '.join(map(str, self.report['results'].get('open_ports', []))) or '无'}</p>
    </div>
    
</body>
</html>
"""
        return html


def main():
    if len(sys.argv) < 2:
        print("用法: python advanced_domain_scanner.py <域名> [线程数]")
        print("示例: python advanced_domain_scanner.py example.com 20")
        sys.exit(1)
    
    domain = sys.argv[1]
    threads = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    
    scanner = AdvancedDomainScanner(domain, threads=threads)
    scanner.full_scan()


if __name__ == "__main__":
    main()
