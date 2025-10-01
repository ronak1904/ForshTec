# Update services.py to use real VirusTotal API

"""
VirusTotal Services
"""
import time
import logging
import requests
from typing import Dict, Any, Optional, List
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from .models import VirusTotalReport, APILog
from datetime import datetime, timezone


logger = logging.getLogger(__name__)


class VirusTotalService:
    """Service for interacting with VirusTotal API"""
    
    def __init__(self):
        self.api_key = settings.VIRUSTOTAL_API_KEY
        self.base_url = settings.VIRUSTOTAL_BASE_URL
        self.rate_limit = settings.VIRUSTOTAL_RATE_LIMIT
        self.last_request_time = 0
    
    def _rate_limit_delay(self):
        """Implement rate limiting"""
        current_time = time.time()
        time_since_last_request = current_time - self.last_request_time
        min_interval = 60 / self.rate_limit  # Convert to seconds
        
        if time_since_last_request < min_interval:
            delay = min_interval - time_since_last_request
            time.sleep(delay)
        
        self.last_request_time = time.time()
    
    def _make_request(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """Make HTTP request to VirusTotal API"""
        self._rate_limit_delay()
        
        headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json"
        }
        
        url = f"{self.base_url}/{endpoint}"

        print(url)
        
        try:
            response = requests.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error for {endpoint}: {e.response.status_code}")
            return None
        except Exception as e:
            logger.error(f"Request error for {endpoint}: {str(e)}")
            return None
    
    def get_domain_report(self, domain: str) -> Optional[Dict[str, Any]]:
        """Get domain report from VirusTotal"""
        endpoint = f"domains/{domain}"
        return self._make_request(endpoint)
    
    def get_ip_report(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get IP address report from VirusTotal"""
        endpoint = f"ip_addresses/{ip_address}"
        return self._make_request(endpoint)
    
    def get_file_report(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """Get file hash report from VirusTotal"""
        endpoint = f"files/{file_hash}"
        return self._make_request(endpoint)
    
    def get_report_by_identifier(self, identifier: str, identifier_type: str) -> Optional[Dict[str, Any]]:
        """Get report by identifier type"""
        if identifier_type == "domain":
            return self.get_domain_report(identifier)
        elif identifier_type == "ip":
            return self.get_ip_report(identifier)
        elif identifier_type == "hash":
            return self.get_file_report(identifier)
        else:
            logger.error(f"Unknown identifier type: {identifier_type}")
            return None


class DataService:
    """Service for managing data operations"""
    
    def __init__(self):
        self.vt_service = VirusTotalService()
    
    def _get_cache_key(self, identifier: str, identifier_type: str) -> str:
        """Generate cache key"""
        return f"vt_report:{identifier_type}:{identifier}"
    
    def _log_api_call(self, endpoint: str, identifier: str, status: int, response_time_ms: int):
        """Log API call to database"""
        APILog.objects.create(
            endpoint=endpoint,
            identifier=identifier,
            response_status=status,
            response_time_ms=response_time_ms
        )
    
    def fetch_and_store_report(self, identifier: str, identifier_type: str) -> Optional[Dict[str, Any]]:
        """Fetch report from VirusTotal and store in database"""
        start_time = time.time()
        
        try:
            # Fetch from VirusTotal API
            report_data = self.vt_service.get_report_by_identifier(identifier, identifier_type)
            response_time_ms = int((time.time() - start_time) * 1000)
            
            if report_data:
                # Parse last analysis date
                last_analysis_date = None
                if 'data' in report_data and 'attributes' in report_data['data']:
                    last_analysis_timestamp = report_data['data']['attributes'].get('last_analysis_date')
                    if last_analysis_timestamp:
                        last_analysis_date = datetime.fromtimestamp(last_analysis_timestamp, tz=timezone.utc)
                
                # Store in database (upsert)
                report, created = VirusTotalReport.objects.update_or_create(
                    identifier=identifier,
                    defaults={
                        'identifier_type': identifier_type,
                        'data': report_data,
                        'last_analysis_date': last_analysis_date,
                        'is_active': True
                    }
                )
                
                # Cache the result
                cache_key = self._get_cache_key(identifier, identifier_type)
                cache.set(cache_key, report_data, settings.CACHE_TTL)
                
                # Log successful API call
                self._log_api_call(f"{identifier_type}_report", identifier, 200, response_time_ms)
                
                logger.info(f"Report stored in database: {identifier} ({identifier_type})")
                return report_data
            else:
                # Log failed API call
                self._log_api_call(f"{identifier_type}_report", identifier, 404, response_time_ms)
                return None
                
        except Exception as e:
            logger.error(f"Error fetching report for {identifier}: {str(e)}")
            response_time_ms = int((time.time() - start_time) * 1000)
            self._log_api_call(f"{identifier_type}_report", identifier, 500, response_time_ms)
            return None
    
    def get_report_from_db(self, identifier: str, identifier_type: str) -> Optional[VirusTotalReport]:
        """Get report from database"""
        try:
            return VirusTotalReport.objects.get(
                identifier=identifier,
                identifier_type=identifier_type,
                is_active=True
            )
        except VirusTotalReport.DoesNotExist:
            return None
    
    def get_report_from_cache(self, identifier: str, identifier_type: str) -> Optional[Dict[str, Any]]:
        """Get report from cache"""
        cache_key = self._get_cache_key(identifier, identifier_type)
        return cache.get(cache_key)
    
    def get_or_fetch_report(self, identifier: str, identifier_type: str, force_refresh: bool = False) -> Optional[Dict[str, Any]]:
        """Get report from cache/DB or fetch from API"""
        print("Sdcsdfsdfsdfdsfsd")
        # Check cache first (unless force refresh)
        if not force_refresh:
            cached_data = self.get_report_from_cache(identifier, identifier_type)
            if cached_data:
                logger.info(f"Report for {identifier} found in cache")
                return cached_data
        
        # Check database
        if not force_refresh:
            db_report = self.get_report_from_db(identifier, identifier_type)
            if db_report:
                logger.info(f"Report for {identifier} found in database")
                # Update cache
                cache_key = self._get_cache_key(identifier, identifier_type)
                cache.set(cache_key, db_report.data, settings.CACHE_TTL)
                return db_report.data
        
        # Fetch from API
        logger.info(f"Fetching report for {identifier} from VirusTotal API")
        return self.fetch_and_store_report(identifier, identifier_type)
    
    def get_all_reports(self, skip: int = 0, limit: int = 100) -> List[VirusTotalReport]:
        """Get all reports with pagination"""
        return list(VirusTotalReport.objects.filter(
            is_active=True
        ).order_by('-created_at')[skip:skip+limit])
    
    def get_reports_by_type(self, identifier_type: str, skip: int = 0, limit: int = 100) -> List[VirusTotalReport]:
        """Get reports by identifier type"""
        return list(VirusTotalReport.objects.filter(
            identifier_type=identifier_type,
            is_active=True
        ).order_by('-created_at')[skip:skip+limit])
