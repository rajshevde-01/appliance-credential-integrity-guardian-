import pytest
from unittest.mock import MagicMock, patch
from src.core import ApplianceAuditor

def test_zyxel_audit_fail():
    # Test behavior when connection fails (Safe state)
    auditor = ApplianceAuditor({})
    with patch('paramiko.SSHClient.connect') as mock_connect:
        mock_connect.side_effect = Exception("Connection Refused")
        result = auditor.audit_zyxel_creds("127.0.0.1")
        assert result['status'] == "secure"

def test_zoho_audit_detection():
    # Test detection of a vulnerable path
    auditor = ApplianceAuditor({})
    with patch('requests.get') as mock_get:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_get.return_value = mock_response
        
        result = auditor.audit_zoho_upload("127.0.0.1")
        assert result['status'] == "POTENTIALLY_VULNERABLE"
