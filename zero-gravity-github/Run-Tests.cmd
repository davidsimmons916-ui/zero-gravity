@echo off
rem Zero Gravity v2.6.6: run the test suite on Windows. Needs Python 3.10+. Proven on Windows with Python 3.15.
cd /d "%~dp0"
python -m pip install -q -r requirements.txt pytest
python -m pytest -q -o faulthandler_timeout=60 security_tests reference_tests break_my_agent/tests --continue-on-collection-errors
echo.
echo Done. "passed" with no "failed" means Zero Gravity works on this PC.
pause
