from django.contrib import admin

# Register your models here.
from django.contrib import admin
from .models import VirusTotalReport, APILog


@admin.register(VirusTotalReport)
class VirusTotalReportAdmin(admin.ModelAdmin):
    list_display = ['identifier', 'identifier_type', 'last_analysis_date', 'created_at', 'is_active']
    list_filter = ['identifier_type', 'is_active', 'created_at']
    search_fields = ['identifier']
    readonly_fields = ['created_at', 'updated_at']
    ordering = ['-created_at']


@admin.register(APILog)
class APILogAdmin(admin.ModelAdmin):
    list_display = ['endpoint', 'identifier', 'response_status', 'response_time_ms', 'created_at']
    list_filter = ['endpoint', 'response_status', 'created_at']
    search_fields = ['identifier', 'endpoint']
    readonly_fields = ['created_at']
    ordering = ['-created_at']