import os
import tempfile
from detector import detect_port_probing


def mock_flow(port, action="REJECT"):
    return {
        "message": (
            f"2 000000000000 eni-test "
            f"198.51.100.23 10.0.1.10 "
            f"50000 {port} 6 1 60 "
            f"1800000000 1800000010 {action} OK"
        )
    }


original_directory = os.getcwd()

with tempfile.TemporaryDirectory() as folder:
    try:
        os.chdir(folder)

        # Test 1: Ordinary accepted traffic
        normal = [mock_flow(80, "ACCEPT")] * 20
        assert detect_port_probing(normal) == []
        print("PASS: Normal traffic")

        # Test 2: Repeated traffic to one port
        repeated = [mock_flow(22)] * 20
        assert detect_port_probing(repeated) == []
        print("PASS: Single-port traffic")

        # Test 3: Simulated multi-port probing
        ports = [22, 23, 25, 80, 443, 445,
                 3000, 8080, 22, 23]

        probing = [mock_flow(port) for port in ports]
        assert len(detect_port_probing(probing)) == 1
        print("PASS: Possible port probing detected")

    finally:
        os.chdir(original_directory)

print("\nAll 3 detection tests passed!")