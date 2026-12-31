param(
  [string]$VmHost = "127.0.0.1",
  [string]$VmUser = "root",
  [string]$RemoteDir = "/root/localra",
  [string]$AgentRemoteDir = "/root/localra-agent"
)

$ErrorActionPreference = "Stop"
$healthUrl = "http://{0}:4175/api/health" -f $VmHost

Write-Host "开始备份 LocalRA 平台与 Agent（主机 ${VmHost}）..."

$remote = @"
set -euo pipefail

REMOTE_DIR='$RemoteDir'
AGENT_REMOTE_DIR='$AgentRemoteDir'
HEALTH_URL='$healthUrl'

restart_services() {
  systemctl start localra.service >/dev/null 2>&1 || true
  systemctl start localra-agent.service >/dev/null 2>&1 || true
}

STAMP=`$(date +%Y%m%d-%H%M%S)
BACKUP_DIR=/root/localra-backup-`$STAMP
BACKUP_TAR=/tmp/localra-backup-`$STAMP.tar.gz
mkdir -p "`$BACKUP_DIR" "`$BACKUP_DIR/data"

echo "正在停止服务以便一致性备份..."
systemctl stop localra-agent.service || true
systemctl stop localra.service

trap restart_services EXIT

echo "正在通过 sqlite3 backup API 备份数据库..."
python3 - "`$REMOTE_DIR/data/localra.db" "`$BACKUP_DIR/localra.db" <<'PY'
import sqlite3
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(src_path)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
PY

echo "正在复制数据目录（仅复制，不输出机密文件内容）..."
cp -a "`$REMOTE_DIR/data/." "`$BACKUP_DIR/data/"

if [ -f "`$AGENT_REMOTE_DIR/agent.env" ]; then
  cp -a "`$AGENT_REMOTE_DIR/agent.env" "`$BACKUP_DIR/agent.env"
fi

tar -czf "`$BACKUP_TAR" -C "`$BACKUP_DIR" .

chmod 700 "`$BACKUP_DIR"
chmod 600 "`$BACKUP_TAR"
for secret_file in \
  "`$BACKUP_DIR/data/operator.password" \
  "`$BACKUP_DIR/data/agent.secret" \
  "`$BACKUP_DIR/data/ai_secret" \
  "`$BACKUP_DIR/agent.env"
do
  if [ -f "`$secret_file" ]; then
    chmod 600 "`$secret_file"
  fi
done

echo "正在重新启动服务..."
systemctl start localra.service
systemctl start localra-agent.service
sleep 1

if ! systemctl is-active --quiet localra.service; then
  echo "错误: localra.service 未能恢复为 active" >&2
  systemctl is-active localra.service || true
  exit 1
fi
if ! systemctl is-active --quiet localra-agent.service; then
  echo "错误: localra-agent.service 未能恢复为 active" >&2
  systemctl is-active localra-agent.service || true
  exit 1
fi
systemctl is-active localra.service
systemctl is-active localra-agent.service

trap - EXIT

echo "正在检查健康接口..."
curl -fsS "`$HEALTH_URL"
echo

echo "BACKUP_DIR=`$BACKUP_DIR"
echo "BACKUP_TAR=`$BACKUP_TAR"

# 仅清理临时文件，保留备份目录与 tar 包
rm -f /tmp/localra-backup-"`$STAMP".db /tmp/localra-sqlite-backup-"`$STAMP"*
echo "备份完成，已保留备份目录与压缩包。"
"@

$remote | ssh -o BatchMode=yes -o StrictHostKeyChecking=no "${VmUser}@${VmHost}" bash -s
if ($LASTEXITCODE -ne 0) { throw "LocalRA 备份失败，退出码 $LASTEXITCODE" }
Write-Host "LocalRA 备份已完成。"
