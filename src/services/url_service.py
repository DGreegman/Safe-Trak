from datetime import datetime
import hashlib
import re
import socket
from typing import List
import aiohttp
import asyncio
from urllib.parse import urlparse
from src.schema.url_schema import SecurityIndicator, URLAnalysisResponse
import tldextract
import logging
import ipaddress
from fastapi import HTTPException
import whois
from bs4 import BeautifulSoup

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class URLSecurityAnalysisService:
    """
        Service for analyzing URLs for security threats.
    """

    def __init__(self): 
        self.suspicious_url = {
            '.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.click', '.download',
            '.stream', '.science', '.racing', '.bid', '.win', '.date', '.loan'
        }

        self.popular_domains = {
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'twitter.com', 'instagram.com', 'linkedin.com',
            'youtube.com', 'netflix.com', 'paypal.com', 'ebay.com',
            'github.com', 'stackoverflow.com', 'reddit.com', 'wikipedia.org'
        }

        self.phishing_keywords = [
            'verify', 'suspend', 'update', 'confirm', 'secure', 'account',
            'login', 'signin', 'banking', 'payment', 'invoice', 'billing'
        ]
        
        self.url_shorteners = {
            'bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 't.co',
            'goo.gl', 'is.gd', 'buff.ly', 'bitly.com'
        }

    async def analyze_url(self, url:str, deep_analysis:bool=True, check_content:bool =True)->URLAnalysisResponse:
        """
        Analyze the URL for security threats.
        """
        indicators = []
        domain_info = {}
        technical_details = {}
        
        try:
            parse_url = urlparse(url)
            extracted = tldextract.extract(url)

            technical_details = {
                "scheme": parse_url.scheme,
                "domain": extracted.domain,
                "suffix": extracted.suffix,
                "subdomain": extracted.subdomain,
                "netloc": parse_url.netloc,
                "full_dormain": f"{extracted.domain}.{extracted.suffix}",
                "path": parse_url.path,
                "query": parse_url.query,
                "fragment": parse_url.fragment
            }

            # basic analysis of the URL
            indicators.extend(await self._analyze_url_structure, parse_url, extracted)

            # Checking for domain reputation and typesquating 
            indicators.extend(await self._check_typosquatting(extracted))

            # cheking for the IP address
            indicators.extend(await self._check_ip_usuage(parse_url))

            # checking for the URL shorteners
            indicators.extend(await self._check_url_shorteners(extracted))

            # checking for Suspicious TLDs
            indicators.extend(await self._check_suspicious_tlds(extracted))


            if deep_analysis:

                # WHOIS analysis
                domain_info, whois_indicators = await self._analyze_whois(f"{extracted.domain}.{extracted.suffix}")

                indicators.extend(whois_indicators)


                # DNS analysis
                indicators.extend(await self._analyze_dns(f"{extracted.domain}.{extracted.suffix}"))


                if check_content:
                    # content analysis
                    indicators.extend(await self._analyze_content(url))

                # extenal threat analysis (mock implementation)
                indicators.extend(await self._check_threat_intelligence(url))

                # Calculate verdict and confidence score
                verdict, confidence_score, risk_level = self._calculate_verdict(indicators)

                # Generate recommendations

                recommendations = self._generate_recommendations(indicators, verdict)


        
            return URLAnalysisResponse(
                url=url,
                verdict=verdict,
                confidence_score=confidence_score,
                risk_level=risk_level,
                indicators=indicators,
                domain_info=domain_info,
                technical_details=technical_details,
                recommendations=recommendations
            )
        except Exception as e:
            logger.error(f"Error analyzing URL {url}: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")
    
    async def _analyze_url_structure(self, url:str, parsed_url, extracted):
        """ this function is to  analyze the url structure for suspicious patterns """

        indicators = []

        # checking for excessive  subdomains

        if extracted.subdomain and len(extracted.subdomain.split('.')) > 3:
            indicators.append(
                SecurityIndicator(
                    type="url_structure",
                    severity="medium",
                    description=f"Excessive subdomains detected: {extracted.subdomain}",
                    confidence=0.7
                )
            )

        # Checking for suspicious characters 
        if re.search(r'[^\w\.\-/:\?&=]', url):
            indicators.append(
                SecurityIndicator(
                    type="url_structure",
                    severity="medium",
                    description="URL contains suspicious characters",
                    confidence=0.6
                )
            )

        if '%' in url and url.count('%') > 5:
            indicators.append(
                SecurityIndicator(
                    type="url_structure",
                    severity="high",
                    description="Excessive URL encoding detected",
                    confidence=0.8
                )
            )
        # checking for very long Url
        if len(url) > 200: 
            indicators.append(
                SecurityIndicator(
                    type="url_structure",
                    severity="medium",
                    description="URL is excessively long",
                    confidence=0.7
                )
            )

        # checking for the presence of query parameters
        if parsed_url.query:
            query_params = parsed_url.query.split('&')
            if len(query_params) > 5:
                indicators.append(
                    SecurityIndicator(
                        type="url_structure",
                        severity="medium",
                        description="Excessive query parameters detected",
                        confidence=0.7
                    )
                )
        return indicators
    
    async def _check_typosquatting(self, extracted):
        """ This Method Checking for Typesquatting """
        indicators = []

        current_domain = f"{extracted.domain}.{extracted.suffix}"

        for popular_domain in self.popular_domains:

            if self._calculate_similarity(current_domain, popular_domain) > 0.8:
                if current_domain != popular_domain:
                    indicators.append(
                        SecurityIndicator(
                            type="typosquatting",
                            severity="critical",
                            description=f"Possible typosquatting detected: {current_domain} resembles {popular_domain}",
                            confidence=0.9
                        )
                    )

        # checking for typosquatting in the domain name

        domain_name = extracted.domain.lower()

        suspicious_patterns = [
            (r'0', 'o'), (r'1', 'l'), (r'1', 'i'), (r'3', 'e'),
            (r'5', 's'), (r'6', 'g'), (r'8', 'b'), (r'9', 'g')
        ]

        for pattern, replacement in suspicious_patterns:
            if pattern in domain_name:
                test_domain = domain_name.replace(pattern, replacement)

                if f"{test_domain}.{extracted.suffix}" in self.popular_domains:
                    indicators.append(
                        SecurityIndicator(
                            type="typosquatting",
                            severity="high",
                            description=f"Possible typosquatting detected: {domain_name} resembles {test_domain}",
                            confidence=0.9
                        )
                    )
        return indicators

    async def _check_ip_usuage(self, parsed_url): 
        """Check if IP address is used instead of domain name"""
        indicators = []
        try:
            # check if hostname is an IP address
            ipaddress.ip_address(parsed_url.hostname)
            indicators.append(SecurityIndicator(
                type="ip_usage",
                severity="high",
                description="IP address used instead of domain name",
                confidence=0.8
            ))
        except (ValueError, TypeError):
            pass
        return indicators

    async def _check_url_shorteners(self, extracted) -> List[SecurityIndicator]:
        """ Check for URL shorteners """
        indicators = [] 

        full_domain = f"{extracted.domain}.{extracted.suffix}"
        if full_domain in self.url_shorteners:
            indicators.append(SecurityIndicator(
                type="url_shortener",
                severity="medium",
                description=f"URL shortener detected - final destination unknown",
                confidence=0.9
            ))

            return indicators
    
    async def _check_suspicious_tld(self, extracted) -> List[SecurityIndicator]:   
        """ Check for suspicious top-level domains """  
        indicators = [] 
        
        if f".{extracted.suffix}" in self.suspicious_tlds:
            indicators.append(SecurityIndicator(
                type="suspicious_tld",
                severity="medium",
                description=f"Suspicious TLD: .{extracted.suffix}",
                confidence=0.6
            ))
        
        return indicators

    async def _analyse_whois(self, domain:str):
        """ Mock WHOIS analysis """

        indicators = []

        domain_info = {}

        try:
            w = whois.whois(domain)
            domain_info = {
                "registrar": str(w.registrar) if w.registrar else "Unknown",
                "creation_date": str(w.creation_date) if w.creation_date else "Unknown",
                "expiration_date": str(w.expiration_date) if w.expiration_date else "Unknown",
                "updated_date": str(w.updated_date) if w.updated_date else "Unknown",
                "name_servers": w.name_servers if w.name_servers else [],
                "emails": w.emails if w.emails else []
            }

            # check if domain is newly registered
            if w.creation_date:
                creation_date = w.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                days_old = (datetime.now() - creation_date).days

                if days_old < 30:
                    indicators.append(SecurityIndicator(
                        type="domain_age",
                        severity="high",
                        description=f"Domain registered only {days_old} days ago",
                        confidence=0.8
                    ))
                
                if days_old < 90:
                    indicators.append(SecurityIndicator(
                        type="domain_age",
                        severity="medium",
                        description=f"Relatively new domain ({days_old} days old)",
                        confidence=0.6
                    ))
        except Exception as e:
            logger.warning(f"WHOIS lookup failed for {domain}: {str(e)}")
            domain_info = {'error': 'WHOIS lookup failed'}

        return domain_info, indicators
    

    async def _analyse_dns(self, domain:str)->List[SecurityIndicator]:
        """Analyze DNS configuration"""
        indicators = []

        try:
            # check if domain resolves
            socket.gethostbyname(domain)

        except socket.gaierror:
            indicators.append(SecurityIndicator(
                type="dns",
                severity="high",
                description="Domain does not resolve",
                confidence=0.9
            ))
    
        return indicators
    

    async def _analyze_content(self, url:str)->List[SecurityIndicator]:
        """Analyze webpage content for phishing indicators"""
        indicators = []
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, allow_redirects=True) as response:
                    if response.status != 200:
                        indicators.append(SecurityIndicator(
                            type="http_status",
                            severity="medium",
                            description=f"HTTP status code: {response.status}",
                            confidence=0.7
                        ))
                        return indicators
                    
                    content = await response.text()
                    soup = BeautifulSoup(content, 'html.parser')
                    
                    # Check for suspicious forms
                    forms = soup.find_all('form')
                    password_forms = [f for f in forms if f.find('input', {'type': 'password'})]
                    
                    if password_forms:
                        indicators.append(SecurityIndicator(
                            type="content_analysis",
                            severity="high",
                            description="Password input form detected",
                            confidence=0.8
                        ))
                    
                    # Check for phishing keywords in content
                    text_content = soup.get_text().lower()
                    keyword_count = sum(1 for keyword in self.phishing_keywords if keyword in text_content)
                    
                    if keyword_count >= 3:
                        indicators.append(SecurityIndicator(
                            type="content_analysis",
                            severity="high",
                            description=f"Multiple phishing keywords detected ({keyword_count})",
                            confidence=0.7
                        ))
                    
                    # Check for suspicious redirects
                    if len(response.history) > 2:
                        indicators.append(SecurityIndicator(
                            type="redirects",
                            severity="medium",
                            description=f"Multiple redirects detected ({len(response.history)})",
                            confidence=0.6
                        ))

        except asyncio.TimeoutError:
            indicators.append(SecurityIndicator(
                type="connection",
                severity="medium",
                description="Connection timeout",
                confidence=0.5
            ))
        except aiohttp.ClientError as e:
            logger.warning(f"HTTP client error during content analysis for {url}: {str(e)}")
        except Exception as e:
            logger.warning(f"Content analysis failed for {url}: {str(e)}")
        
        return indicators
    

    async def _check_threat_intelligence(self, url:str)->List[SecurityIndicator]:
        """Check against threat intelligence sources (mock implementation)"""
        indicators = []

        # This is a mock implementation. In production, you would integrate with:
        # - VirusTotal API
        # - PhishTank API
        # - Google Safe Browsing API
        # - OpenPhish feeds
        # - URLVoid API
        
        # Mock threat intelligence check

        url_hash = hashlib.md5(url.encode()).hexdigest()

        # Simulate some URLs being flagged
        if url_hash[-1] in '0123':  # 40% chance of being flagged
            indicators.append(SecurityIndicator(
                type="threat_intelligence",
                severity="critical",
                description="URL flagged by threat intelligence sources",
                confidence=0.95
            ))
        
        return indicators
    

    def _calculate_similarity(self, str1:str, str2:str)->float:
        """Calculate similarity between two strings using Levenshtein distance"""
        if len(str1) < len(str2):
            return self._calculate_similarity(str2, str1)
        
        if len(str2) == 0:
            return 0.0
        
        previous_row = list(range(len(str2) + 1))
        for i, c1 in enumerate(str1):
            current_row = [i + 1]
            for j, c2 in enumerate(str2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return 1.0 - (previous_row[-1] / max(len(str1), len(str2)))
    


    def _calculate_verdict(self, indicators: List[SecurityIndicator]) -> tuple:
        """Calculate overall verdict based on indicators"""
        if not indicators:
            return "safe", 0.9, "low"
        
        # Weight indicators by severity
        severity_weights = {
            'low': 1,
            'medium': 3,
            'high': 7,
            'critical': 15
        }
        
        total_risk_score = 0
        max_possible_score = 0
        
        for indicator in indicators:
            weight = severity_weights[indicator.severity]
            risk_contribution = weight * indicator.confidence
            total_risk_score += risk_contribution
            max_possible_score += weight
        
        if max_possible_score == 0:
            return "safe", 0.9, "low"
        
        # Normalize risk score
        normalized_risk = total_risk_score / max_possible_score
        
        # Determine verdict
        if normalized_risk >= 0.7:
            return "dangerous", normalized_risk, "critical"
        elif normalized_risk >= 0.4:
            return "suspicious", normalized_risk, "high"
        elif normalized_risk >= 0.2:
            return "suspicious", normalized_risk, "medium"
        else:
            return "safe", 1.0 - normalized_risk, "low"


    def _generate_recommendations(self, indicators: List[SecurityIndicator], verdict: str) -> List[str]:
        """Generate security recommendations based on analysis"""
        recommendations = []
        
        if verdict == "dangerous":
            recommendations.append("⚠️ DO NOT visit this URL - it appears to be malicious")
            recommendations.append("Report this URL to your security team or local authorities")
        elif verdict == "suspicious":
            recommendations.append("Exercise extreme caution if accessing this URL")
            recommendations.append("Consider using a sandbox environment for investigation")
            recommendations.append("Verify the URL through official channels")
        
        # Specific recommendations based on indicators
        indicator_types = {i.type for i in indicators}
        
        if "typosquatting" in indicator_types:
            recommendations.append("Verify you have the correct spelling of the intended website")
        
        if "url_shortener" in indicator_types:
            recommendations.append("Expand shortened URLs using a URL expander service before clicking")
        
        if "ip_usage" in indicator_types:
            recommendations.append("Be cautious of URLs using IP addresses instead of domain names")
        
        if "domain_age" in indicator_types:
            recommendations.append("Newly registered domains require extra scrutiny")
        
        # General recommendations
        if verdict != "safe":
            recommendations.extend([
                "Use updated antivirus software",
                "Keep your browser and OS updated",
                "Consider using a reputable URL scanner service"
            ])
        
        return recommendations
        
analyzer = URLSecurityAnalysisService()

# print(url_analyzer.url_shorteners)
# print(type(url_analyzer.url_shorteners))