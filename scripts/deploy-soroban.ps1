# Build & deploy the Soroban Custom Smart Account Firewall to Stellar Testnet.
# Prerequisites: Rust (wasm32v1-none target) + Stellar CLI (`stellar`).

$ErrorActionPreference = "Stop"

$ContractDir = Join-Path $PSScriptRoot "..\contracts\zk-policy-firewall"
Set-Location $ContractDir

Write-Host "Building Soroban contract..."
cargo build --target wasm32v1-none --release

$WasmPath = Join-Path $ContractDir "target\wasm32v1-none\release\zk_policy_firewall.wasm"
if (-not (Test-Path $WasmPath)) {
  throw "Expected WASM artifact not found at $WasmPath"
}

Write-Host "Deploying to Stellar Testnet..."
stellar contract deploy `
  --wasm $WasmPath `
  --network testnet `
  --source-account alice
