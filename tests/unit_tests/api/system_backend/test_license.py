from datetime import datetime, timedelta, timezone
from unittest import TestCase

import requests_mock

from hvac.adapters import JSONAdapter
from hvac.api.system_backend import License


def make_license():
    """Build a Vault license whose validity period includes the current time."""
    now = datetime.now(timezone.utc)
    timestamp_format = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "start_time": (now - timedelta(days=30)).strftime(timestamp_format),
        "expiration_time": (now + timedelta(days=335)).strftime(timestamp_format),
        "termination_time": (now + timedelta(days=365)).strftime(timestamp_format),
        "features": ["HSM", "Performance Replication"],
        "license_id": "7d3a9c1e-0000-0000-0000-000000000000",
    }


class TestLicense(TestCase):
    @requests_mock.Mocker()
    def test_read_license_status(self, requests_mocker):
        expected_status_code = 200
        license_info = make_license()
        mock_response = {
            "data": {
                "autoloading_used": True,
                "autoloaded": license_info,
                "persisted_autoload": license_info,
            },
        }
        mock_url = "http://localhost:8200/v1/sys/license/status"
        requests_mocker.register_uri(
            method="GET",
            url=mock_url,
            status_code=expected_status_code,
            json=mock_response,
        )
        client = License(adapter=JSONAdapter())
        response = client.read_license_status()

        self.assertEqual(
            first=mock_response,
            second=response,
        )
