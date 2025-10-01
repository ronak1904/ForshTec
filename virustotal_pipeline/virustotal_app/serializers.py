from rest_framework import serializers
from .models import VirusTotalReport


class VirusTotalReportSerializer(serializers.ModelSerializer):
    """Serializer for VirusTotal report"""
    
    class Meta:
        model = VirusTotalReport
        fields = ['id', 'identifier', 'identifier_type', 'data', 
                 'last_analysis_date', 'created_at', 'updated_at']


class ReportRequestSerializer(serializers.Serializer):
    """Serializer for report request"""
    identifier = serializers.CharField(max_length=255)
    identifier_type = serializers.ChoiceField(choices=VirusTotalReport.IDENTIFIER_TYPES)
    force_refresh = serializers.BooleanField(default=False)


class RefreshRequestSerializer(serializers.Serializer):
    """Serializer for refresh request"""
    identifier = serializers.CharField(max_length=255)
    identifier_type = serializers.ChoiceField(choices=VirusTotalReport.IDENTIFIER_TYPES)


class HealthResponseSerializer(serializers.Serializer):
    """Serializer for health check response"""
    status = serializers.CharField()
    timestamp = serializers.DateTimeField()
    version = serializers.CharField()
    database = serializers.BooleanField()
    cache = serializers.BooleanField()