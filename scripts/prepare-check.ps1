$ErrorActionPreference = "Stop"
$directory = Join-Path $PSScriptRoot "../.check"
New-Item -ItemType Directory -Force -Path $directory | Out-Null
$archives = @{
 "1.10.0" = "8EE3E6BEAA94FB961B91C845446E3300CF0E995CB3995448DA320EAD88B8666B"
 "1.11.0" = "F7CAC29824E80F841CA904FB65AC36E29D350C7096384AAFF90A295C2EB9CB7C"
 "1.12.0" = "49A5B90B390974A87B4660308446DFD9630F60AC655F76383ABBD5F0994B09B3"
 "x" = "D27C5B986C1DEBED9C7EAB4FA56F7DC3CD199FCB5048E7950EDEF9F9586A0CA6"
 "m" = "6AE922B2CED2B5845098EAC03877804E8D2A65F24FA77331AF5CC54DE85D97D6"
}
foreach ($version in $archives.Keys) {
  $url = switch ($version) {
    "x" { "https://github.com/XTLS/Xray-core/releases/download/v25.6.8/Xray-windows-64.zip" }
    "m" { "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-windows-amd64-compatible-v1.19.10.zip" }
    default { "https://github.com/SagerNet/sing-box/releases/download/v$version/sing-box-$version-windows-amd64.zip" }
  }
  $zip = Join-Path $directory "$version.zip"
  if (!(Test-Path -LiteralPath $zip)) {
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
  }
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash -ne $archives[$version]) {
    throw "Archive mismatch: $version"
  }
  $destination = Join-Path $directory $version
  if (!(Test-Path -LiteralPath $destination)) {
    Expand-Archive -LiteralPath $zip -DestinationPath $destination
  }
}
