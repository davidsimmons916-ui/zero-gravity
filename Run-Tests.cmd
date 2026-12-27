@echo off
rem Zero Gravity v2.7.4: run the test suite on Windows. Needs Python 3.10+.
rem Proven 2026-12-23 on Windows 11, Python 3.15.2, Docker 29.9.3: 716 passed, 0 failed.
rem With Docker closed: 689 passed, 0 failed, and the 27 sandbox tests are listed as SKIPPED (see README.md).
rem v2.7.2: the sandbox tests need the Docker image zg-sandbox:1 (break_my_agent\README.md says how to build it).
rem If it exists and you have not chosen another image, this file now points the tests at it. Before, those
rem tests were skipped without a word unless you had set ZG_TEST_IMAGE yourself.
setlocal
cd /d "%~dp0"
if not defined ZG_TEST_IMAGE (
  docker image inspect zg-sandbox:1 >nul 2>&1
  if errorlevel 1 (
    echo NOTE: Docker is not running or the image zg-sandbox:1 is not built. The sandbox tests will be SKIPPED.
  ) else (
    set ZG_TEST_IMAGE=zg-sandbox:1
    set ZG_TEST_PY=/usr/local/bin/python3
    echo Docker image zg-sandbox:1 found. The sandbox tests will run against real Docker.
  )
)
python -m pip install -q -r requirements.txt pytest
python -m pytest -q -rs -o faulthandler_timeout=60 security_tests reference_tests break_my_agent/tests --continue-on-collection-errors
echo.
echo Done. "passed" with no "failed" means Zero Gravity works on this PC.
echo Lines that start with SKIPPED say what did not run here, and why.
pause
