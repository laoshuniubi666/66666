#!/usr/bin/env python3
"""
域名自动化扫描工具 - Domain Automation Scanner
支持DNS、WHOIS、SSL、性能、安全等多维度分析
"""

import socket
import requests
import json
import time
import ssl
import re
from datetime import datetime
from urllib.parse import urljoin, urlparse
import subprocess
import sys
import os

class DomainScanner:
    def __init__(self, domain):
        self.domain = domain.replace('http://', '').replace('https://', '').replace('www.', '').strip()
        self.report = {
            'domain': self.domain,
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'results': {}
        }
    
    def scan(self):
        """执行完整扫描"""
        print(f"\n{'='*70}")
        print(f"🔍 开始扫描域名: {self.domain}")
        print(f"{'='*70}\n")
        
        # 1. IP和基础信息
        self.get_ip_info()
        time.sleep(0.5)
        
        # 2. DNS记录
        self.get_dns_records()
        time.sleep(0.5)
        
        # 3. HTTP信息
        self.get_http_info()
        time.sleep(0.5)
        
        # 4. SSL证书
        self.get_ssl_info()
        time.sleep(0.5)
        
        # 5. 性能测试
        self.test_performance()
        time.sleep(0.5)
        
        # 6. 子域扫描
        self.scan_subdomains()
        time.sleep(0.5)
        
        # 7. 安全检查
        self.security_check()
        time.sleep(0.5)
        
        # 8. SEO分析
        self.seo_analysis()
        
        return self.report
    
    def get_ip_info(self):
        """获取IP和基础信息"""
        print("[1/8] 📋 获取IP和基础信息...")
        
        try:
            ip = socket.gethostbyname(self.domain)
            self.report['results']['ip'] = ip
            print(f"  ✓ IP地址: {ip}")
            
            # 反向DNS
            try:
                host = socket.gethostbyaddr(ip)[0]
                self.report['results']['reverse_dns'] = host
                print(f"  ✓ 反向DNS: {host}")
            except:
                print("  ⚠️  无反向DNS记录")
        except:
            print("  ❌ 域名解析失败")
    
    def get_dns_records(self):
        """获取DNS记录"""
        print("\n[2/8] 🌐 获取DNS记录...")
        
        dns_data = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
        
        for record_type in record_types:
            try:
                cmd = f"nslookup -type={record_type} {self.domain}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
                
                if result.returncode == 0:
                    dns_data[record_type] = result.stdout
                    print(f"  ✓ {record_type}记录: 获取成功")
            except:
                pass
        
        self.report['results']['dns'] = dns_data
    
    def get_http_info(self):
        """获取HTTP响应信息"""
        print("\n[3/8] 🏗️ 获取HTTP信息...")
        
        try:
            url = f"http://{self.domain}"
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
            
            response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
            
            http_data = {
                'status_code': response.status_code,
                'server': response.headers.get('Server', 'Unknown'),
                'content_type': response.headers.get('Content-Type', 'Unknown'),
                'page_size': len(response.content),
                'redirect_url': response.url if response.history else None
            }
            
            self.report['results']['http'] = http_data
            
            print(f"  ✓ 状态码: {response.status_code}")
            print(f"  ✓ 服务器: {http_data['server']}")
            print(f"  ✓ 页面大小: {http_data['page_size']} 字节")
            
        except Exception as e:
            print(f"  ⚠️  HTTP请求失败: {str(e)[:50]}")
    
    def get_ssl_info(self):
        """获取SSL证书信息"""
        print("\n[4/8] 🔒 获取SSL证书...")
        
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_data = {
                        'version': cert.get('version'),
                        'issuer': str(cert.get('issuer')),
                        'subject': str(cert.get('subject')),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter'),
                        'valid': True
                    }
                    
                    self.report['results']['ssl'] = ssl_data
                    print(f"  ✓ SSL证书有效")
                    print(f"  ✓ 版本: {ssl_data['version']}")
                    
        except Exception as e:
            self.report['results']['ssl'] = {'valid': False, 'error': str(e)[:50]}
            print(f"  ⚠️  SSL检查失败或无证书")
    
    def test_performance(self):
        """性能测试"""
        print("\n[5/8] 📊 性能测试...")
        
        try:
            perf_data = {}
            
            # 响应时间
            start = time.time()
            socket.gethostbyname(self.domain)
            perf_data['dns_time'] = round(time.time() - start, 3)
            print(f"  ✓ DNS解析时间: {perf_data['dns_time']}秒")
            
            # HTTP响应时间
            start = time.time()
            requests.get(f"http://{self.domain}", timeout=10)
            perf_data['http_time'] = round(time.time() - start, 3)
            print(f"  ✓ HTTP响应时间: {perf_data['http_time']}秒")
            
            self.report['results']['performance'] = perf_data
            
        except Exception as e:
            print(f"  ❌ 性能测试失败")
    
    def scan_subdomains(self):
        """扫描常见子域"""
        print("\n[6/8] 🌍 扫描子域名...")
        
        subdomains = ['www', 'mail', 'ftp', 'api', 'admin', 'test', 'dev', 'staging',
                     'cdn', 'blog', 'shop', 'app', 'mobile', 'server']
        
        found = []
        for sub in subdomains:
            try:
                full = f"{sub}.{self.domain}"
                socket.gethostbyname(full)
                found.append(full)
                print(f"  ✓ 发现: {full}")
            except:
                pass
        
        self.report['results']['subdomains'] = found
        print(f"  总计: {len(found)}个子域")
    
    def security_check(self):
        """安全检查"""
        print("\n[7/8] 🔐 安全检查...")
        
        try:
            headers = {'User-Agent': 'Mozilla/5.0'}
            response = requests.get(f"http://{self.domain}", headers=headers, timeout=5)
            
            security = {
                'has_https': response.status_code < 400,
                'security_headers': {}
            }
            
            # 检查安全头
            sec_headers = ['X-Frame-Options', 'X-Content-Type-Options', 
                          'Content-Security-Policy', 'Strict-Transport-Security']
            
            for h in sec_headers:
                if h in response.headers:
                    security['security_headers'][h] = '✓'
                else:
                    security['security_headers'][h] = '✗'
            
            self.report['results']['security'] = security
            
            found = sum(1 for v in security['security_headers'].values() if v == '✓')
            print(f"  ✓ 安全头检查: {found}/{len(sec_headers)}已配置")
            
        except:
            print(f"  ⚠️  安全检查失败")
    
    def seo_analysis(self):
        """SEO分析"""
        print("\n[8/8] 📈 SEO分析...")
        
        try:
            headers = {'User-Agent': 'Mozilla/5.0'}
            response = requests.get(f"http://{self.domain}", headers=headers, timeout=10)
            
            seo = {
                'title': re.search(r'<title>(.*?)</title>', response.text, re.I),
                'h1_count': len(re.findall(r'<h1[^>]*>', response.text, re.I)),
                'images_count': len(re.findall(r'<img[^>]*>', response.text, re.I)),
                'links_count': len(re.findall(r'<a[^>]*href=', response.text, re.I))
            }
            
            if seo['title']:
                seo['title'] = seo['title'].group(1)[:60]
            
            self.report['results']['seo'] = seo
            
            print(f"  ✓ 标题: {seo['title']}")
            print(f"  ✓ H1标签: {seo['h1_count']}个")
            print(f"  ✓ 图片: {seo['images_count']}张")
            print(f"  ✓ 链接: {seo['links_count']}个")
            
        except:
            print(f"  ⚠️  SEO分析失败")
    
    def save_reports(self):
        """保存报告"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # JSON报告
        json_file = f"{self.domain}_{timestamp}.json"
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(self.report, f, indent=2, ensure_ascii=False)
        
        # Markdown报告
        md_file = f"{self.domain}_{timestamp}.md"
        md_content = self.generate_markdown()
        with open(md_file, 'w', encoding='utf-8') as f:
            f.write(md_content)
        
        print(f"\n{'='*70}")
        print("✅ 扫描完成！报告已保存:")
        print(f"  📄 JSON: {json_file}")
        print(f"  📝 Markdown: {md_file}")
        print(f"{'='*70}\n")
    
    def generate_markdown(self):
        """生成Markdown报告"""
        md = f"""# 域名扫描报告

**域名**: `{self.report['domain']}`  
**扫描时间**: {self.report['scan_time']}

---

## 📋 基础信息

- **IP地址**: {self.report['results'].get('ip', 'N/A')}
- **反向DNS**: {self.report['results'].get('reverse_dns', 'N/A')}

## 🌐 DNS记录

```
{str(self.report['results'].get('dns', {}))[:500]}
```

## 🏗️ HTTP信息

| 项目 | 值 |
|------|-----|
| 状态码 | {self.report['results'].get('http', {}).get('status_code', 'N/A')} |
| 服务器 | {self.report['results'].get('http', {}).get('server', 'N/A')} |
| 页面大小 | {self.report['results'].get('http', {}).get('page_size', 'N/A')} 字节 |

## 🔒 SSL证书

- **有效**: {self.report['results'].get('ssl', {}).get('valid', False)}
- **版本**: {self.report['results'].get('ssl', {}).get('version', 'N/A')}

## 📊 性能指标

- **DNS时间**: {self.report['results'].get('performance', {}).get('dns_time', 'N/A')}秒
- **HTTP时间**: {self.report['results'].get('performance', {}).get('http_time', 'N/A')}秒

## 🌍 子域名

"""
        
        subs = self.report['results'].get('subdomains', [])
        if subs:
            for sub in subs:
                md += f"- {sub}\n"
        else:
            md += "未发现子域\n"
        
        md += f"""

## 🔐 安全

{str(self.report['results'].get('security', {}))[:300]}

## 📈 SEO

- **H1标签**: {self.report['results'].get('seo', {}).get('h1_count', 0)}
- **图片数**: {self.report['results'].get('seo', {}).get('images_count', 0)}
- **链接数**: {self.report['results'].get('seo', {}).get('links_count', 0)}

---

*报告由Domain Scanner自动生成*
"""
        return md


def main():
    if len(sys.argv) < 2:
        print("用法: python domain_scanner.py <域名>")
        print("示例: python domain_scanner.py example.com")
        sys.exit(1)
    
    domain = sys.argv[1]
    scanner = DomainScanner(domain)
    scanner.scan()
    scanner.save_reports()


if __name__ == "__main__":
    main()
