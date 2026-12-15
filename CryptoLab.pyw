#!/usr/bin/python3.12
"""Launch the legacy Tkinter demo directly from this checkout on Windows."""

import os
import sys
from pathlib import Path

if __name__ == "__main__":
    project = Path(__file__).resolve().parent
    os.chdir(project)
    sys.path.insert(0, str(project / "src"))
    from secure_messaging.__main__ import main

    if len(sys.argv) == 1:
        sys.argv.append("--legacy-demo")
    main()
