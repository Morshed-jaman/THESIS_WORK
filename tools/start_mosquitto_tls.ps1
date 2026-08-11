$MosquittoExe = "C:\Program Files\mosquitto\mosquitto.exe"
$ConfigPath = "D:\CSE_21201016_BRAC\Thesis\final_p2\mosquitto_tls.conf"

if (-not (Test-Path -LiteralPath $MosquittoExe)) {
    Write-Error "Mosquitto not found at $MosquittoExe"
    exit 1
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Error "TLS config not found at $ConfigPath. Run: python tools/setup_tls_mosquitto.py"
    exit 1
}

& "C:\Program Files\mosquitto\mosquitto.exe" -c "D:\CSE_21201016_BRAC\Thesis\final_p2\mosquitto_tls.conf" -v
