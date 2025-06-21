from typing import Dict, List
from pydantic import BaseModel, HttpUrl, Field


class URLAnalysisRequest(BaseModel):
    url: str
    deep_analysis: bool = True
    check_content: bool = True

class SecurityIndicator(BaseModel):
    type: str
    severity: str  # low, medium, high, critical
    description: str
    confidence: float  # 0.0 to 1.0

class URLAnalysisResponse(BaseModel):
    url: str
    verdict: str  # safe, suspicious, dangerous
    confidence_score: float
    risk_level: str  # low, medium, high, critical
    indicators: List[SecurityIndicator]
    domain_info: Dict
    technical_details: Dict
    recommendations: List[str]