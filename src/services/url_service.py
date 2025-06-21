


from urllib.parse import urlparse
from src.schema.url_schema import URLAnalysisResponse
import tldextract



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

    def analyze_url(self, url:str, deep_analysis:bool=True, check_content:bool =True)->URLAnalysisResponse:
        """
        Analyze the URL for security threats.
        """
        indicators = []
        domain_url = {}
        technical_details = {}
        
        try:
            parse_url = urlparse(url)
            extracted = tldextract.extract(parse_url.netloc)
        
        return {
            "url": self.url,
            "is_safe": True,
            "threats": []
        }
    
url_sec = URLSecurityAnalysisService()

print(url_sec.url_shorteners)
print(type(url_sec.url_shorteners))