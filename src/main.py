import asyncio
from datetime import datetime
from typing import List
from fastapi import FastAPI, HTTPException

from schema.url_schema import URLAnalysisRequest, URLAnalysisResponse
from services.url_service import analyzer, logger


app = FastAPI(
    title="URL Security Analyzer",
    description="Advanced API for detecting phishing, typosquatting, and malicious URLs",
    version="1.0.0"
)




@app.get("/")
async def root():
    return {
        "message": "URL Security Analyzer API",
        "version": "1.0.0",
        "endpoints": {
            "analyze": "/analyze",
            "health": "/health",
            "docs": "/docs"
        }
    }



@app.post("/analyze", response_model=URLAnalysisResponse)
async def analyze_url(request: URLAnalysisRequest):
    """Analyze a URL for security threats"""
    try:
        result = await analyzer.analyze_url(
            request.url,
            request.deep_analysis,
            request.check_content
        )
        return result
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))
    


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}



# Batch analysis endpoint
@app.post("/analyze/batch")
async def analyze_urls_batch(urls: List[str], deep_analysis: bool = True, check_content: bool = True):
    """Analyze multiple URLs in batch"""
    if len(urls) > 10:  # Limit batch size
        raise HTTPException(status_code=400, detail="Maximum 10 URLs allowed per batch")
    
    tasks = []
    for url in urls:
        task = analyzer.analyze_url(url, deep_analysis, check_content)
        tasks.append(task)
    
    try:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Handle any exceptions in results
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                processed_results.append({
                    "url": urls[i],
                    "error": str(result),
                    "verdict": "error"
                })
            else:
                processed_results.append(result)
        
        return {"results": processed_results}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Batch analysis failed: {str(e)}")