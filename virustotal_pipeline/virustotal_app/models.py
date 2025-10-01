from django.db import models

# Create your models here.
"""
VirusTotal Data Models
"""
from django.db import models
from django.utils import timezone


class VirusTotalReport(models.Model):
    """VirusTotal report model"""
    
    IDENTIFIER_TYPES = [
        ('domain', 'Domain'),
        ('ip', 'IP Address'),
        ('hash', 'File Hash'),
    ]
    
    identifier = models.CharField(max_length=255, unique=True, db_index=True)
    identifier_type = models.CharField(max_length=50, choices=IDENTIFIER_TYPES)
    data = models.JSONField()
    last_analysis_date = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)
    
    class Meta:
        db_table = 'virustotal_reports'
        indexes = [
            models.Index(fields=['identifier_type']),
            models.Index(fields=['created_at']),
        ]
    
    def __str__(self):
        return f"{self.identifier_type}:{self.identifier}"


class APILog(models.Model):
    """API usage log model"""
    
    endpoint = models.CharField(max_length=255)
    identifier = models.CharField(max_length=255)
    response_status = models.IntegerField()
    response_time_ms = models.IntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'api_logs'
        indexes = [
            models.Index(fields=['endpoint']),
            models.Index(fields=['created_at']),
        ]
    
    def __str__(self):
        return f"{self.endpoint} - {self.identifier} ({self.response_status})"