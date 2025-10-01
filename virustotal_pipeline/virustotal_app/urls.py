"""
URL configuration for virustotal_app
"""
from django.urls import path
from . import views

urlpatterns = [
    # Root endpoint
    path('', views.root_view, name='root'),
    
    # Health check
    path('api/v1/health/', views.health_check, name='health_check'),
    
    # Report endpoints
    path('api/v1/reports/<str:identifier_type>/<str:identifier>/', views.get_report, name='get_report'),
    path('api/v1/reports/', views.create_report, name='create_report'),
    path('api/v1/reports/', views.list_reports, name='list_reports'),
    
    # Refresh endpoint
    path('api/v1/refresh/', views.refresh_report, name='refresh_report'),
    
    # Cache management
    path('api/v1/cache/<str:identifier_type>/<str:identifier>/', views.clear_cache, name='clear_cache'),
]