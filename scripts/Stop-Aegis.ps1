# Stop-Aegis.ps1 — Stop any running AegisMCP processes
param(
    [int]$ManagementPort = 8787
)

Write-Host "[Stop] Stopping AegisMCP processes..."
$procs = Get-Process -Name "aegis" -ErrorAction SilentlyContinue
if ($procs) {
    $procs | Stop-Process -Force
    Write-Host "[Stop] Stopped $($procs.Count) aegis process(es)."
} else {
    Write-Host "[Stop] No aegis processes found running."
}

# Check if management port is still listening.
$conn = Get-NetTCPConnection -LocalPort $ManagementPort -State Listen -ErrorAction SilentlyContinue
if ($conn) {
    Write-Warning "[Stop] Port $ManagementPort still in use by PID $($conn.OwningProcess)."
} else {
    Write-Host "[Stop] Management port $ManagementPort is now free."
}
Write-Host "[Stop] Done."
