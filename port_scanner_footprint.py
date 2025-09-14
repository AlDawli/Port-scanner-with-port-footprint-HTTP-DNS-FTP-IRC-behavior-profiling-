#!/usr/bin/env python3
"""
Advanced Port Scanner with Service Footprinting
Performs protocol-specific probes to identify services and configurations
"""

import socket
import ssl
import json
import time
import threading
import argparse
import sys
import re
import dns.resolver
import dns.zone
import dns.query
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
import requests
import ftplib
from typing import Dict, List, Tuple, Optional, Any

class ServiceFingerprinter:
    """Base class for service-specific fingerprinting"""
    
    def __init__(self, timeout: int = 5):
        self.timeout = timeout
        
    def probe(self, host: str, port: int, **kwargs) -> Dict[str, Any]:
        """Override in subclasses to implement protocol-specific probing"""
        raise NotImplementedError

class HTTPFingerprinter(ServiceFingerprinter):
    """HTTP/HTTPS service fingerprinter"""
    
    def probe(self, host: str, port: int, **kwargs) -> Dict[str, Any]:
        footprint = {
            'service': 'HTTP',
            'banner': '',
            'headers': {},
            'tls_cert': {},
            'security_headers': {},
            'findings': []
        }
        
        is_https = port in [443, 8443] or kwargs.get('force_https', False)
        scheme = 'https' if is_https else 'http'
        url = f"{scheme}://{host}:{port}/"
        
        try:
            # Configure session with timeout
            session = requests.Session()
            session.verify = False  # Don't verify SSL in scanning context
            requests.packages.urllib3.disable_warnings()
            
            # Send HEAD request first
            response = session.head(url, timeout=self.timeout, allow_redirects=True)
            
            # Extract headers
            footprint['headers'] = dict(response.headers)
            footprint['banner'] = response.headers.get('Server', 'Unknown')
            footprint['status_code'] = response.status_code
            
            # Check for security headers
            security_headers = {
                'X-Frame-Options': response.headers.get('X-Frame-Options'),
                'X-Content-Type-Options': response.headers.get('X-Content-Type-Options'),
                'Strict-Transport-Security': response.headers.get('Strict-Transport-Security'),
                'Content-Security-Policy': response.headers.get('Content-Security-Policy'),
                'X-XSS-Protection': response.headers.get('X-XSS-Protection')
            }
            footprint['security_headers'] = {k: v for k, v in security_headers.items() if v}
            
            # TLS Certificate information for HTTPS
            if is_https:
                try:
                    cert_info = self._get_tls_cert(host, port)
                    footprint['tls_cert'] = cert_info
                except Exception as e:
                    footprint['tls_cert'] = {'error': str(e)}
            
            # Check for common admin paths (safe GET requests)
            admin_paths = ['/admin', '/administrator', '/wp-admin', '/phpmyadmin', '/manager']
            for path in admin_paths:
                try:
                    admin_resp = session.head(f"{scheme}://{host}:{port}{path}", timeout=2)
                    if admin_resp.status_code in [200, 301, 302, 401, 403]:
                        footprint['findings'].append(f"Admin interface potentially at {path} (HTTP {admin_resp.status_code})")
                except:
                    pass
            
            # Check robots.txt
            try:
                robots_resp = session.get(f"{scheme}://{host}:{port}/robots.txt", timeout=2)
                if robots_resp.status_code == 200:
                    footprint['findings'].append("robots.txt accessible")
            except:
                pass
                
        except Exception as e:
            footprint['error'] = str(e)
            
        return footprint
    
    def _get_tls_cert(self, host: str, port: int) -> Dict[str, Any]:
        """Extract TLS certificate information"""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((host, port), timeout=self.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                
                return {
                    'subject': dict(x[0] for x in cert['subject']),
                    'issuer': dict(x[0] for x in cert['issuer']),
                    'version': cert['version'],
                    'serial_number': cert['serialNumber'],
                    'not_before': cert['notBefore'],
                    'not_after': cert['notAfter'],
                    'subject_alt_names': [x[1] for x in cert.get('subjectAltName', [])]
                }

class DNSFingerprinter(ServiceFingerprinter):
    """DNS service fingerprinter"""
    
    def probe(self, host: str, port: int, **kwargs) -> Dict[str, Any]:
        footprint = {
            'service': 'DNS',
            'banner': '',
            'recursion_allowed': False,
            'version': '',
            'findings': []
        }
        
        try:
            # Test recursion by querying external domain
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [host]
            resolver.port = port
            resolver.timeout = self.timeout
            
            # Try recursive query
            try:
                answer = resolver.resolve('google.com', 'A')
                footprint['recursion_allowed'] = True
                footprint['findings'].append("DNS recursion allowed - potential amplification risk")
            except:
                footprint['recursion_allowed'] = False
            
            # Try to get DNS version (BIND version query)
            try:
                version_query = dns.message.make_query('version.bind', 'TXT', 'CH')
                response = dns.query.udp(version_query, host, timeout=self.timeout, port=port)
                if response.answer:
                    version_info = str(response.answer[0][0]).strip('"')
                    footprint['version'] = version_info
                    footprint['banner'] = f"DNS Server: {version_info}"
            except:
                pass
                
            # AXFR attempt (only if authorized)
            if kwargs.get('authorized', False):
                try:
                    # This is a sensitive operation - only perform with explicit authorization
                    test_domains = ['example.com', 'localhost']  # Safe test domains
                    for domain in test_domains:
                        try:
                            zone = dns.zone.from_xfr(dns.query.xfr(host, domain, port=port, timeout=self.timeout))
                            footprint['findings'].append(f"AXFR allowed for {domain}")
                            break
                        except:
                            continue
                except:
                    pass
                    
        except Exception as e:
            footprint['error'] = str(e)
            
        return footprint

class FTPFingerprinter(ServiceFingerprinter):
    """FTP service fingerprinter"""
    
    def probe(self, host: str, port: int, **kwargs) -> Dict[str, Any]:
        footprint = {
            'service': 'FTP',
            'banner': '',
            'anonymous_allowed': False,
            'findings': []
        }
        
        try:
            ftp = ftplib.FTP()
            ftp.set_debuglevel(0)
            
            # Connect and get banner
            welcome = ftp.connect(host, port, timeout=self.timeout)
            footprint['banner'] = welcome
            
            # Test anonymous login (only if authorized or in safe mode)
            if kwargs.get('authorized', False) or kwargs.get('safe_anonymous_test', True):
                try:
                    ftp.login('anonymous', 'anonymous@example.com')
                    footprint['anonymous_allowed'] = True
                    footprint['findings'].append("Anonymous FTP login allowed")
                    
                    # List directory (safe operation)
                    try:
                        files = ftp.nlst()
                        if files:
                            footprint['findings'].append(f"Anonymous access shows {len(files)} items in root")
                    except:
                        pass
                    
                    ftp.quit()
                except ftplib.error_perm:
                    footprint['anonymous_allowed'] = False
                except:
                    pass
            
            ftp.close()
            
        except Exception as e:
            footprint['error'] = str(e)
            
        return footprint

class IRCFingerprinter(ServiceFingerprinter):
    """IRC service fingerprinter"""
    
    def probe(self, host: str, port: int, **kwargs) -> Dict[str, Any]:
        footprint = {
            'service': 'IRC',
            'banner': '',
            'server_name': '',
            'version': '',
            'findings': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Send IRC handshake
            sock.send(b'NICK scanner\r\n')
            sock.send(b'USER scanner 0 * :Scanner\r\n')
            
            # Read response
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            footprint['banner'] = response.strip()
            
            # Parse IRC server info
            lines = response.split('\r\n')
            for line in lines:
                if line.startswith(':') and '001' in line:
                    # Welcome message contains server info
                    parts = line.split()
                    if len(parts) > 0:
                        footprint['server_name'] = parts[0][1:]  # Remove leading ':'
                elif 'VERSION' in line.upper():
                    footprint['version'] = line
            
            sock.close()
            
        except Exception as e:
            footprint['error'] = str(e)
            
        return footprint

class PortScanner:
    """Main port scanner with service fingerprinting"""
    
    def __init__(self, timeout: int = 5, max_threads: int = 50):
        self.timeout = timeout
        self.max_threads = max_threads
        
        # Initialize fingerprinters
        self.fingerprinters = {
            80: HTTPFingerprinter(timeout),
            443: HTTPFingerprinter(timeout),
            8080: HTTPFingerprinter(timeout),
            8443: HTTPFingerprinter(timeout),
            53: DNSFingerprinter(timeout),
            21: FTPFingerprinter(timeout),
            6667: IRCFingerprinter(timeout),
            6668: IRCFingerprinter(timeout),
        }
        
        # Common ports to scan
        self.common_ports = [
            21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995,
            1433, 3306, 3389, 5432, 5900, 6667, 8080, 8443
        ]
    
    def scan_port(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        """Scan a single port and return footprint if open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:  # Port is open
                footprint = {
                    'host': host,
                    'port': port,
                    'state': 'open',
                    'timestamp': datetime.now().isoformat(),
                    'service_info': {}
                }
                
                # Perform service-specific fingerprinting
                if port in self.fingerprinters:
                    try:
                        service_info = self.fingerprinters[port].probe(host, port)
                        footprint['service_info'] = service_info
                        footprint['severity'] = self._calculate_severity(service_info)
                    except Exception as e:
                        footprint['service_info'] = {'error': f'Fingerprinting failed: {str(e)}'}
                        footprint['severity'] = 'low'
                else:
                    # Generic banner grab for unknown services
                    banner = self._grab_banner(host, port)
                    footprint['service_info'] = {
                        'service': 'unknown',
                        'banner': banner
                    }
                    footprint['severity'] = 'low'
                
                return footprint
            
        except Exception as e:
            return None
        
        return None
    
    def _grab_banner(self, host: str, port: int) -> str:
        """Generic banner grabbing for unknown services"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Send generic probe
            sock.send(b'\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner
        except:
            return 'No banner'
    
    def _calculate_severity(self, service_info: Dict[str, Any]) -> str:
        """Calculate severity based on findings"""
        findings = service_info.get('findings', [])
        
        high_risk_indicators = [
            'recursion allowed', 'anonymous', 'admin interface', 'axfr allowed'
        ]
        
        for finding in findings:
            for indicator in high_risk_indicators:
                if indicator.lower() in finding.lower():
                    return 'high'
        
        if service_info.get('banner') and 'error' not in service_info:
            return 'medium'
        
        return 'low'
    
    def scan_host(self, host: str, ports: List[int] = None, authorized: bool = False) -> List[Dict[str, Any]]:
        """Scan all specified ports on a host"""
        if ports is None:
            ports = self.common_ports
        
        print(f"Scanning {host} on {len(ports)} ports...")
        
        results = []
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, host, port): port 
                for port in ports
            }
            
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    results.append(result)
        
        return results
    
    def generate_report(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate a comprehensive report from scan results"""
        report = {
            'scan_time': datetime.now().isoformat(),
            'total_open_ports': len(results),
            'hosts_scanned': len(set(r['host'] for r in results)),
            'severity_summary': {'high': 0, 'medium': 0, 'low': 0},
            'actionable_findings': [],
            'service_summary': {},
            'detailed_results': results
        }
        
        # Analyze results
        for result in results:
            severity = result.get('severity', 'low')
            report['severity_summary'][severity] += 1
            
            # Collect actionable findings
            findings = result.get('service_info', {}).get('findings', [])
            for finding in findings:
                report['actionable_findings'].append({
                    'host': result['host'],
                    'port': result['port'],
                    'finding': finding,
                    'severity': severity
                })
            
            # Service summary
            service = result.get('service_info', {}).get('service', 'unknown')
            if service not in report['service_summary']:
                report['service_summary'][service] = 0
            report['service_summary'][service] += 1
        
        return report

def main():
    parser = argparse.ArgumentParser(description='Advanced Port Scanner with Service Footprinting')
    parser.add_argument('host', help='Target host to scan')
    parser.add_argument('-p', '--ports', help='Comma-separated list of ports (default: common ports)')
    parser.add_argument('-t', '--timeout', type=int, default=5, help='Connection timeout in seconds')
    parser.add_argument('--threads', type=int, default=50, help='Maximum number of threads')
    parser.add_argument('--authorized', action='store_true', 
                       help='Enable intrusive tests (AXFR, anonymous login attempts)')
    parser.add_argument('-o', '--output', help='Output file for JSON report')
    parser.add_argument('--json', action='store_true', help='Output in JSON format')
    
    args = parser.parse_args()
    
    # Parse ports
    ports = None
    if args.ports:
        try:
            ports = [int(p.strip()) for p in args.ports.split(',')]
        except ValueError:
            print("Error: Invalid port format. Use comma-separated integers.")
            sys.exit(1)
    
    # Initialize scanner
    scanner = PortScanner(timeout=args.timeout, max_threads=args.threads)
    
    try:
        # Perform scan
        results = scanner.scan_host(args.host, ports, authorized=args.authorized)
        
        if not results:
            print(f"No open ports found on {args.host}")
            sys.exit(0)
        
        # Generate report
        report = scanner.generate_report(results)
        
        if args.json:
            output = json.dumps(report, indent=2)
            print(output)
        else:
            # Human-readable output
            print(f"\n=== Port Scan Report for {args.host} ===")
            print(f"Scan completed at: {report['scan_time']}")
            print(f"Open ports found: {report['total_open_ports']}")
            print(f"Severity distribution: High: {report['severity_summary']['high']}, "
                  f"Medium: {report['severity_summary']['medium']}, "
                  f"Low: {report['severity_summary']['low']}")
            
            print(f"\n=== Service Summary ===")
            for service, count in report['service_summary'].items():
                print(f"  {service}: {count} ports")
            
            if report['actionable_findings']:
                print(f"\n=== Actionable Findings ===")
                for finding in sorted(report['actionable_findings'], 
                                    key=lambda x: {'high': 3, 'medium': 2, 'low': 1}[x['severity']], 
                                    reverse=True):
                    print(f"  [{finding['severity'].upper()}] {finding['host']}:{finding['port']} - {finding['finding']}")
            
            print(f"\n=== Detailed Results ===")
            for result in results:
                service_info = result['service_info']
                print(f"\nPort {result['port']}/tcp - {service_info.get('service', 'unknown')}")
                if 'banner' in service_info and service_info['banner']:
                    print(f"  Banner: {service_info['banner']}")
                if 'findings' in service_info:
                    for finding in service_info['findings']:
                        print(f"  Finding: {finding}")
        
        # Save to file if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\nReport saved to: {args.output}")
            
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()
