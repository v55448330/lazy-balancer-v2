package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

type maintenanceHTTPServer struct {
	server *http.Server
	done   *sync.WaitGroup
}

// defaultMaintenancePort 主节点的管理端口：维护页在容器替换期间顶替面板监听它。
const defaultMaintenancePort = 8000

// startMaintenance deliberately has no address parameter: the listener binds only
// the node's management port on every interface (8000 for the primary node, the
// host-side port of a slave otherwise), and callers start it only after the
// manager has stopped.
func startMaintenance(jobDir string, port int) (maintenanceServer, error) {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler: newMaintenanceHandler(jobDir), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	done := &sync.WaitGroup{}
	done.Add(1)
	go func() {
		defer done.Done()
		_ = server.Serve(listener)
	}()
	return &maintenanceHTTPServer{server: server, done: done}, nil
}

func (s *maintenanceHTTPServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := s.server.Shutdown(ctx)
	s.done.Wait()
	return err
}

func newMaintenanceHandler(jobDir string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		serveMaintenanceMethod(w, r, func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(maintenancePage))
		})
	})
	mux.HandleFunc("/status.json", func(w http.ResponseWriter, r *http.Request) {
		serveMaintenanceMethod(w, r, func(w http.ResponseWriter) {
			status, err := appupgrade.ReadStatus(jobDir)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"state":"unavailable"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(status)
		})
	})
	return mux
}

func serveMaintenanceMethod(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter)) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	serve(w)
}

func productionHealth(ctx context.Context, port int) bool {
	client := &http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // loopback self-signed health probe only
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, endpoint := range []string{fmt.Sprintf("https://127.0.0.1:%d/health", port), fmt.Sprintf("http://127.0.0.1:%d/health", port)} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		response.Body.Close()
		if response.StatusCode == http.StatusOK {
			return true
		}
	}
	return false
}

const maintenancePage = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Lazy Balancer · 系统升级中 · Upgrade in progress</title>
<style>
:root{font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#172033;background:#f3f5f8;font-synthesis:none}
*{box-sizing:border-box;border-radius:0}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}
main{width:min(680px,100%);background:#fff;border:1px solid #d8dee8;box-shadow:0 16px 48px #17203318;padding:32px}
header{display:flex;align-items:flex-start;justify-content:space-between;gap:24px;border-bottom:1px solid #e3e8ef;padding-bottom:24px}
.brand{font-size:12px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:#52627a;margin-bottom:12px}
h1{font-size:28px;line-height:1.25;margin:0;font-weight:680}button{font:inherit;font-size:13px;padding:8px 12px;border:1px solid #9eacbd;background:#fff;color:#172033;cursor:pointer}button:focus-visible{outline:2px solid #2563eb;outline-offset:2px}
.stage{display:flex;align-items:center;gap:12px;margin:24px 0 12px;font-size:16px;font-weight:650}.marker{width:12px;height:12px;background:#2563eb;flex:none}
#version{color:#52627a;font-size:13px;margin:0 0 24px}.notice{border-left:2px solid #2563eb;background:#f5f8fd;padding:16px;margin-top:24px;font-size:13px;line-height:1.7;color:#42516a}
footer{margin-top:24px;padding-top:16px;border-top:1px solid #e3e8ef;color:#64748b;font-size:12px;line-height:1.6}body .en{display:none}html.en body .en{display:inline}html.en body .zh{display:none}
@media(prefers-color-scheme:dark){:root{color:#e5edf8;background:#111722}main{background:#192231;border-color:#344258;box-shadow:none}.brand,#version,footer{color:#9baec5}header,footer{border-color:#344258}button{background:#192231;color:#e5edf8;border-color:#65758b}.notice{background:#202d42;color:#b7c8dc}}
@media(max-width:560px){main{padding:24px}header{gap:16px}h1{font-size:24px}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style>
</head>
<body><main>
<header><div><div class="brand">Lazy Balancer</div><h1><span class="zh">系统升级中</span><span class="en">Upgrade in progress</span></h1></div><button id="lang" type="button" aria-label="Switch language">EN / 中文</button></header>
<div class="stage" role="status" aria-live="polite"><span class="marker" aria-hidden="true"></span><span id="stage">正在准备升级 / Preparing upgrade</span></div>
<p id="version"></p>
<div class="notice"><span class="zh">此页面每 3 秒读取一次真实阶段。管理容器停止与重新启动的瞬间会有短暂状态页空窗；代理流量在容器替换期间也会短暂中断。页面不展示命令、日志或凭据。</span><span class="en">This page reads the real stage every 3 seconds. The status page has a brief gap while the management container stops or starts; proxy traffic is also briefly interrupted during replacement. No commands, logs, or credentials are shown.</span></div>
<footer><span class="zh">无需刷新整个页面。若升级失败，更新器会执行健康门禁回滚。</span><span class="en">No manual refresh is needed. If the health gate fails, the updater rolls back automatically.</span></footer>
</main>
<script>
(()=>{const root=document.documentElement;const lang=document.getElementById('lang');const setLang=value=>{root.classList.toggle('en',value==='en');root.lang=value==='en'?'en':'zh-CN';try{localStorage.setItem('lb_maintenance_locale',value)}catch{}};
let saved='';try{saved=localStorage.getItem('lb_maintenance_locale')||''}catch{}setLang(saved||((navigator.language||'').toLowerCase().startsWith('zh')?'zh':'en'));lang.addEventListener('click',()=>setLang(root.classList.contains('en')?'zh':'en'));
const labels={prepared:['升级计划已准备','Upgrade plan prepared'],awaiting_updater:['等待主机更新器','Waiting for host updater'],verifying:['正在验证签名与备份','Verifying signature and backup'],pulling:['正在拉取已签名镜像','Pulling signed image'],stopping:['正在停止当前容器','Stopping current container'],recreating:['正在重建容器','Recreating container'],health_check:['正在执行健康检查','Running health checks'],rolling_back:['正在回滚原容器','Rolling back original container'],completed:['升级完成','Upgrade completed'],failed:['升级失败','Upgrade failed'],rolled_back:['已回滚原版本','Rolled back to previous version'],'upgrade.healthGateFailed':['健康门禁失败，已回滚原版本；请检查启动健康状态后重新预检','Health gate failed; the original was restored. Review startup health and run preflight again'],'upgrade.rollbackFailed':['自动回滚失败；请按主机恢复说明检查原容器与端口，不要重复执行请求','Automatic rollback failed; inspect the original container and port using the host recovery guide, and do not repeat the request']};
const refresh=async()=>{try{const response=await fetch('/status.json',{cache:'no-store'});if(!response.ok)throw new Error('status');const data=await response.json();const label=data.state==='running'&&data.stage==='rolling_back'?labels.rolling_back:(data.error_key&&labels[data.error_key])||labels[data.stage]||labels[data.state]||['正在处理','Processing'];document.getElementById('stage').textContent=root.classList.contains('en')?label[1]:label[0];document.getElementById('version').textContent=data.target_version||''}catch{document.getElementById('stage').textContent=root.classList.contains('en')?'Reconnecting to the service…':'正在重新连接服务…'}finally{setTimeout(refresh,3000)}};refresh()})();
</script></body></html>`
