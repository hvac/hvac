from unittest import TestCase, skipIf

from tests import utils
from tests.utils.hvac_integration_test_case import HvacIntegrationTestCase


@skipIf(
    not utils.is_enterprise() or utils.vault_version_lt("1.8.0"),
    "License status requires Enterprise Vault 1.8+",
)
class TestLicense(HvacIntegrationTestCase, TestCase):
    def test_read_license_status(self):
        data = self.client.sys.read_license_status()["data"]
        self.assertIsInstance(data["autoloading_used"], bool)
        # Vault versions before 1.11 also support stored licenses.
        source = "autoloaded" if data["autoloading_used"] else "stored"
        self.assertTrue(data[source]["license_id"])
