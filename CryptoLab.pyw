#!/usr/bin/python3.12
"""Launch the account-backed CryptoLab desktop app on Windows."""

import os
import sys
from pathlib import Path

if __name__ == "__main__":
    if getattr(sys, "frozen", False):
        project = Path(sys.executable).resolve().parent
        if project.name == "dist" and (project.parent / "CryptoLab.cmd").exists():
            project = project.parent
    else:
        project = Path(__file__).resolve().parent
        sys.path.insert(0, str(project / "src"))
    os.chdir(project)
    from secure_messaging.__main__ import main

    if not any(mode in sys.argv for mode in ("--legacy-demo", "--demo", "--desktop")):
        sys.argv.append("--desktop")
    main()
