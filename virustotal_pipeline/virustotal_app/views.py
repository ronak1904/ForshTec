# Update views.py to actually store data

"""
VirusTotal API Views
"""
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.core.cache import cache
from django.utils import timezone
from django.db import connection
from .models import VirusTotalReport
from .serializers import (
    VirusTotalReportSerializer, 
    ReportRequestSerializer, 
    RefreshRequestSerializer,
    HealthResponseSerializer
)
from .services import DataService
import logging

logger = logging.getLogger(__name__)


@api_view(['GET'])
def health_check(request):
    """Health check endpoint"""
    try:
        # Test database connection
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        db_status = True
    except Exception:
        db_status = False
    
    # Test cache connection
    try:
        cache.set("health_check", "ok", 10)
        cache_status = cache.exists("health_check")
    except Exception:
        cache_status = False
    
    health_data = {
        'status': 'healthy' if db_status and cache_status else 'unhealthy',
        'timestamp': timezone.now(),
        'version': '1.0.0',
        'database': db_status,
        'cache': cache_status
    }
    
    serializer = HealthResponseSerializer(health_data)
    return Response(serializer.data)


@api_view(['GET'])
def get_report(request, identifier_type, identifier):
    """Get VirusTotal report by identifier"""
    
    # Validate identifier type
    if identifier_type not in ['domain', 'ip', 'hash']:
        return Response(
            {'detail': 'Invalid identifier type. Must be domain, ip, or hash'}, 
            status=status.HTTP_400_BAD_REQUEST
        )
    
    force_refresh = request.GET.get('force_refresh', 'false').lower() == 'true'
    
    # Use DataService to get or fetch report
    data_service = DataService()
    report_data = data_service.get_or_fetch_report(identifier, identifier_type, force_refresh)
    
    if not report_data:
        return Response(
            {'detail': 'Report not found'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    # Get the database record for response
    db_report = data_service.get_report_from_db(identifier, identifier_type)
    if not db_report:
        return Response(
            {'detail': 'Report not found in database'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    serializer = VirusTotalReportSerializer(db_report)
    return Response(serializer.data)


@api_view(['POST'])
def create_report(request):
    """Create/fetch a new VirusTotal report"""
    serializer = ReportRequestSerializer(data=request.data)
    
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    data = serializer.validated_data
    identifier = data['identifier']
    identifier_type = data['identifier_type']
    force_refresh = data['force_refresh']
    
    # Use DataService to get or fetch report
    data_service = DataService()
    report_data = data_service.get_or_fetch_report(identifier, identifier_type, force_refresh)
    
    if not report_data:
        return Response(
            {'detail': 'Report not found or could not be fetched'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    # Get the database record for response
    db_report = data_service.get_report_from_db(identifier, identifier_type)
    if not db_report:
        return Response(
            {'detail': 'Report not found in database'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    serializer = VirusTotalReportSerializer(db_report)
    return Response(serializer.data, status=status.HTTP_201_CREATED)


@api_view(['GET'])
def list_reports(request):
    """List all reports with optional filtering"""
    identifier_type = request.GET.get('identifier_type')
    page = int(request.GET.get('page', 1))
    page_size = int(request.GET.get('page_size', 100))
    
    data_service = DataService()
    
    if identifier_type:
        if identifier_type not in ['domain', 'ip', 'hash']:
            return Response(
                {'detail': 'Invalid identifier type. Must be domain, ip, or hash'}, 
                status=status.HTTP_400_BAD_REQUEST
            )
        reports = data_service.get_reports_by_type(identifier_type, (page-1)*page_size, page_size)
    else:
        reports = data_service.get_all_reports((page-1)*page_size, page_size)
    
    serializer = VirusTotalReportSerializer(reports, many=True)
    
    return Response({
        'reports': serializer.data,
        'total': len(reports),
        'page': page,
        'page_size': page_size,
        'total_pages': (len(reports) + page_size - 1) // page_size
    })


@api_view(['POST'])
def refresh_report(request):
    """Refresh a report from VirusTotal API"""
    serializer = RefreshRequestSerializer(data=request.data)
    
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    data = serializer.validated_data
    identifier = data['identifier']
    identifier_type = data['identifier_type']
    
    # Use DataService to fetch and store report
    data_service = DataService()
    report_data = data_service.fetch_and_store_report(identifier, identifier_type)
    
    if not report_data:
        return Response(
            {'detail': 'Report not found or could not be refreshed'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    # Get the database record for response
    db_report = data_service.get_report_from_db(identifier, identifier_type)
    if not db_report:
        return Response(
            {'detail': 'Report not found in database'}, 
            status=status.HTTP_404_NOT_FOUND
        )
    
    serializer = VirusTotalReportSerializer(db_report)
    return Response(serializer.data)


@api_view(['DELETE'])
def clear_cache(request, identifier_type, identifier):
    """Clear cache for a specific report"""
    
    if identifier_type not in ['domain', 'ip', 'hash']:
        return Response(
            {'detail': 'Invalid identifier type. Must be domain, ip, or hash'}, 
            status=status.HTTP_400_BAD_REQUEST
        )
    
    data_service = DataService()
    cache_key = data_service._get_cache_key(identifier, identifier_type)
    
    success = cache.delete(cache_key)
    
    if success:
        return Response({'message': f'Cache cleared for {identifier_type}:{identifier}'})
    else:
        return Response({'message': f'Cache entry not found for {identifier_type}:{identifier}'})


@api_view(['GET'])
def root_view(request):
    """Root endpoint"""
    return Response({
        'message': 'VirusTotal Data Pipeline API',
        'version': '1.0.0',
        'docs': '/admin/',
        'endpoints': {
            'health': '/api/v1/health/',
            'get_report': '/api/v1/reports/{identifier_type}/{identifier}/',
            'create_report': '/api/v1/reports/',
            'list_reports': '/api/v1/reports/',
            'refresh_report': '/api/v1/refresh/',
            'clear_cache': '/api/v1/cache/{identifier_type}/{identifier}/'
        }
    })
