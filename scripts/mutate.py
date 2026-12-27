#!/usr/bin/env python3
"""把防护逐条拆掉，确认测试或评测会报错。

在仓库副本上进行，不改动仓库本身。全部被发现时退出码为 0。
用法：python3 scripts/mutate.py [名称 ...]
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = {**os.environ, "GOFLAGS": "-trimpath"}  # 副本之间共用编译缓存

P = 'internal/policy/policy.go'
X = 'internal/proxy/proxy.go'
W = 'internal/wire/wire.go'
B = 'internal/approval/broker.go'
S = 'internal/approval/server.go'
A = 'internal/audit/audit.go'
M = 'cmd/holdpoint/main.go'
# (名称, 文件, 原代码, 拆掉防护后的代码)
MUTANTS = [
    ('deny 遇到无法判断时跳过',P,'if m == unclear && r.Action == Deny {','if false {'),
    ('ask 遇到无法判断时跳过',P,'if m == unclear && r.Action == Ask && held == nil {','if false {'),
    ('不检查多余参数',P,'if r.Action == Allow && len(r.When) > 0 {','if false {'),
    ('不检查相似参数名',P,'if other != name && strings.EqualFold(other, name) {','if false {'),
    ('不限预算总额',P,'.Cmp(r.Budget.sumMax) > 0','.Cmp(r.Budget.sumMax) > 9'),
    ('接受重复键',W,'if _, dup := obj[key]; dup {','if false {'),
    ('不检查相似信封键',X,'if k != n && strings.EqualFold(k, n) {','if false {'),
    ('不校验工具定义',X,'	if !p.isVerified(name) {\n		return refuse','	if false {\n		return refuse'),
    ('批准后不再复核定义',X,'case !p.isVerified(name):','case false:'),
    ('审计写失败照样放行',X,'Reason: d.Reason, Spent: d.Spent}, true) {','Reason: d.Reason, Spent: d.Spent}, true) && false {'),
    ('允许任意通知',X,'case slices.Contains(clientNotifications, method):','case true:'),
    ('允许任意方法',X,'if method != "tools/call" && !slices','if false && !slices'),
    ('允许重复 id',X,'	if dup {\n','	if false {\n'),
    ('后续输入不需人工',X,'if _, retry := params["inputResponses"]; retry ||','if false &&'),
    ('不脱敏',X,'v = "[redacted]"','_ = v'),
    ('不摘除未审说明',X,'!p.Lock.MatchesInstructions(text)','!p.Lock.MatchesInstructions(text) && false'),
    ('转发不请自来的应答',X,'if q == nil || !q.forwarded {','if q == nil {\n		p.mu.Unlock()\n		return p.toCli.send(msg)\n	}\n	if false {'),
    ('放行服务端请求',X,'if method != "ping" && !slices','if false && !slices'),
    ('取消后仍应答',X,'	if silent {','	if silent && false {'),
    ('批准与取消同时到达不复查',B,'if err := ctx.Err(); err != nil {\n			return false, err','if err := ctx.Err(); false {\n			return false, err'),
    ('不限待审批数量',B,'if len(b.pending) >= MaxPending {','if false {'),
    ('审批接口不验令牌',S,'!= 1 {','== 7 {'),
    ('审批接口不验 Host',S,'if r.Host != host {','if false {'),
    ('审计不校验哈希',A,'if !hmac.Equal([]byte(want), []byte(rec.Hash)) {','if !hmac.Equal([]byte(want), []byte(rec.Hash)) && false {'),
    ('审计不校验链',A,'if rec.Seq != n || rec.Prev != head.Hash {','if false {'),
    ('重启不恢复预算',M,'pol.Restore(r.Rule, r.Spent, at)','_ = at'),
]


def go(cwd, *args):
    return subprocess.run(["go", *args], cwd=cwd, env=ENV, capture_output=True, text=True)


def run(mutant):
    """返回 (名称, 是否被发现, 说明)。"""
    name, file, old, new = mutant
    with tempfile.TemporaryDirectory(prefix="holdpoint-mutant-") as tmp:
        repo = Path(tmp) / "repo"
        shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git", "private"))
        path = repo / file
        source = path.read_text()
        if source.count(old) != 1:
            return name, False, f"脚本过期：{file} 里找到 {source.count(old)} 处目标代码"
        path.write_text(source.replace(old, new))
        test = go(repo, "test", "-vet=off", "-timeout=25s", "./internal/...")
        if "build failed" in test.stdout:
            return name, False, "变异后编译失败，不能算发现：" + test.stderr[:200]
        if test.returncode:
            failed = [l.split()[2] for l in test.stdout.splitlines() if l.startswith("--- FAIL")]
            return name, True, "单元测试 " + ", ".join(failed)
        ev = go(repo, "run", "./eval", "-calls", "20")
        if ev.returncode:
            return name, True, "评测 " + ev.stderr.splitlines()[0]
        return name, False, "漏网"


def main():
    chosen = [m for m in MUTANTS if len(sys.argv) < 2 or m[0] in sys.argv[1:]]
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(run, chosen))
    for name, found, detail in results:
        print("发现" if found else "漏网", name, "|", detail)
    found = sum(r[1] for r in results)
    print(f"\n{found}/{len(results)} 处被发现")
    sys.exit(found != len(results))


if __name__ == "__main__":
    main()
