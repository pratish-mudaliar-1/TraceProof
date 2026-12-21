param(
    [string]$Scenario = "original_chain",
    [switch]$StepMode
)
$ErrorActionPreference = "Stop"
$argsList = @("-m", "backend.cli", "new-run", "--scenario", $Scenario)
if ($StepMode) { $argsList += "--step-mode" }
.\.venv\Scripts\python.exe @argsList
