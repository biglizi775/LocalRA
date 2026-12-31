param(
  [string]$VmHost = "127.0.0.1",
  [string]$VmUser = "root",
  [int]$Port = 4175,
  [string]$RemoteDir = "/root/localra"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$bundle = Join-Path $root "localra-vm-deploy.tar.gz"
$files = @(
  "index.html",
  "server.py",
  "safe_executor.py",
  "policy.py",
  "agent.py",
  "BACKEND.md",
  "localra.service",
  "localra-agent.service"
)
$healthUrl = "http://{0}:{1}/api/health" -f $VmHost, $Port
$platformUrl = "http://{0}:{1}" -f $VmHost, $Port

Push-Location $root
try {
  foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $file))) {
      throw "Missing deploy file: $file"
    }
  }
  tar -czf $bundle @files
  scp -o StrictHostKeyChecking=no $bundle "${VmUser}@${VmHost}:/tmp/localra-vm-deploy.tar.gz"
  $remote = @"
set -e
mkdir -p '$RemoteDir'
mkdir -p '$RemoteDir/data'
tar -xzf /tmp/localra-vm-deploy.tar.gz -C '$RemoteDir'
rm -f /tmp/localra-vm-deploy.tar.gz
python3 -m py_compile '$RemoteDir/server.py' '$RemoteDir/safe_executor.py' '$RemoteDir/policy.py' '$RemoteDir/agent.py'
install -m 0644 '$RemoteDir/localra.service' /etc/systemd/system/localra.service
systemctl daemon-reload
systemctl enable localra.service
systemctl restart localra.service
for i in 1 2 3 4 5 6 7 8 9 10; do
  if [ -s '$RemoteDir/data/agent.secret' ]; then
    break
  fi
  sleep 1
done
test -s '$RemoteDir/data/agent.secret'
systemctl is-active --quiet localra.service
mkdir -p /root/localra-agent /root/localra-agent/data
cp -f '$RemoteDir/agent.py' '$RemoteDir/policy.py' '$RemoteDir/safe_executor.py' /root/localra-agent/
AGENT_SECRET=`$(tr -d '\r\n' < '$RemoteDir/data/agent.secret')
umask 077
cat > /root/localra-agent/agent.env <<EOF
LOCALRA_PLATFORM=$platformUrl
LOCALRA_AGENT_ID=agent-local-vm
LOCALRA_AGENT_SECRET=`$AGENT_SECRET
LOCALRA_AGENT_MODE=both
LOCALRA_AGENT_HOST=127.0.0.1
LOCALRA_AGENT_PORT=4176
LOCALRA_AGENT_DATA=/root/localra-agent/data
EOF
chmod 600 /root/localra-agent/agent.env
install -m 0644 '$RemoteDir/localra-agent.service' /etc/systemd/system/localra-agent.service
systemctl daemon-reload
systemctl enable localra-agent.service
systemctl restart localra-agent.service
sleep 1
systemctl is-active --quiet localra-agent.service
python3 -c "import urllib.request; print(urllib.request.urlopen('$healthUrl').read().decode())"
"@
  $remote | ssh -o StrictHostKeyChecking=no "${VmUser}@${VmHost}" bash -s
  if ($LASTEXITCODE -ne 0) { throw "VM deployment failed with exit code $LASTEXITCODE" }
  Write-Host "LocalRA deployed on http://${VmHost}:${Port}"
}
finally {
  if (Test-Path -LiteralPath $bundle) { Remove-Item -LiteralPath $bundle -Force }
  Pop-Location
}
