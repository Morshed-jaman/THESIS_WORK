$MosquittoExe = "C:\Program Files\mosquitto\mosquitto.exe"

if (-not (Test-Path -LiteralPath $MosquittoExe)) {
    Write-Error "Mosquitto not found at $MosquittoExe"
    exit 1
}

& "C:\Program Files\mosquitto\mosquitto.exe" -p 1883 -v
