$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
  node --input-type=module -e "import {binaries} from './scripts/binaries.js';binaries()"
  if ($LASTEXITCODE -ne 0) { throw "Core preparation failed" }
} finally {
  Pop-Location
}
