# Windows: arranca la IA local (Ollama, si está instalada), la API simulada del SOC (:8000) y nuestra API + UI (:8080).
#   $env:OLLAMA_HOST="http://IP-del-portatil-con-GPU:11434"; $env:TARVIA_LLM_MODEL="qwen2.5:7b"; .\run.ps1
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$data = if ($env:TARVIA_DATA) { $env:TARVIA_DATA } else { (Resolve-Path (Join-Path $here "..\DTT-UAB-The-Hack")).Path }
$py = Join-Path $here "..\.venv\Scripts"
if (-not $env:OLLAMA_HOST) {
  try { Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 1 | Out-Null }
  catch { if (Get-Command ollama -ErrorAction SilentlyContinue) { Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden; Write-Host "IA local: Ollama arrancado" } }
}
try { Invoke-RestMethod http://127.0.0.1:8000/containment/log -TimeoutSec 1 | Out-Null }
catch { Start-Process (Join-Path $py "uvicorn.exe") -ArgumentList "mock_soc_api:app --port 8000 --log-level warning" -WorkingDirectory (Join-Path $data "06_herramientas") -WindowStyle Hidden }
$env:TARVIA_DATA = $data
Write-Host "Abre http://localhost:8080  (modo demo: tecla d)"
Set-Location $here
& (Join-Path $py "uvicorn.exe") server.app:app --port 8080
