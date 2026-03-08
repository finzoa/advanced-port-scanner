import unittest
import socket
from unittest.mock import patch, MagicMock
from code import NmapEngine  # Assumes your main file is named code.py

class TestNmapEngine(unittest.TestCase):
    """
    Unit tests for the core scanning logic and utility functions.
    """

    def setUp(self):
        """Initializes the engine for testing."""
        self.engine = NmapEngine()

    def test_resolve_target_valid(self):
        """Tests if a valid hostname resolves to an IP address."""
        hostname = "scanme.nmap.org"
        resolved_host, resolved_ip = self.engine.resolve_target(hostname)
        self.assertEqual(resolved_host, hostname)
        # Verify that the output is a valid IP string format
        self.assertTrue(len(resolved_ip.split('.')) == 4)

    def test_resolve_target_empty(self):
        """Tests that an empty target raises a ValueError."""
        with self.assertRaises(ValueError):
            self.engine.resolve_target("")

    def test_parse_ports_top(self):
        """Verifies that 'Top Ports' mode returns the predefined list."""
        ports = self.engine.parse_ports("Top Ports", "")
        self.assertEqual(ports, NmapEngine.COMMON_PORTS)
        self.assertIn(80, ports)

    def test_parse_ports_range(self):
        """Verifies that a port range (e.g., 20-25) is correctly parsed."""
        ports = self.engine.parse_ports("Range", "20-25")
        self.assertEqual(ports, [20, 21, 22, 23, 24, 25])

    def test_parse_ports_invalid_range(self):
        """Tests that invalid range inputs raise a ValueError."""
        with self.assertRaises(ValueError):
            self.engine.parse_ports("Range", "1024-80") # End is smaller than start

    @patch('subprocess.call')
    def test_check_host_up_success(self, mock_ping):
        """Tests host discovery success using a mocked system ping."""
        mock_ping.return_value = 0 # 0 indicates success in system calls
        is_up = self.engine.check_host_up("127.0.0.1")
        self.assertTrue(is_up)

    @patch('socket.socket')
    def test_scan_single_target_open(self, mock_socket):
        """Tests if an open port is correctly identified."""
        # Mocking socket.connect_ex to return 0 (Success/Open)
        mock_instance = mock_socket.return_value
        mock_instance.connect_ex.return_value = 0
        
        result = self.engine.scan_single_target("127.0.0.1", 80)
        self.assertIsNotNone(result)
        self.assertEqual(result[1], "OPEN")

if __name__ == "__main__":
    unittest.main(verbosity=2)