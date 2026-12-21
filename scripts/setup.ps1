$ErrorActionPreference = "Stop"
if (-not (Test-Path ".venv")) {
    python -m venv .venv
}
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Push-Location frontend
if (Test-Path "package-lock.json") { npm ci } else { npm install }
npx playwright install chromium
Pop-Location
.\.venv\Scripts\python.exe -m backend.cli setup
Push-Location frontend
npm run build
Pop-Location
.\.venv\Scripts\python.exe -m backend.cli doctor
