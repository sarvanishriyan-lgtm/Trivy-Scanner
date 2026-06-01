#!/usr/bin/env python3
"""
Run script for Trivy Vulnerability Scanner Dashboard
"""

import sys
import os

# Add the parent directory to Python path to import trivy_scanner
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from trivy_scanner.app import create_app

if __name__ == "__main__":
    app = create_app()
    _debug = os.environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    _port = int(os.environ.get("PORT", "5000"))
    app.run(debug=_debug, host="0.0.0.0", port=_port)