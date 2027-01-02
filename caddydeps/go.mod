module lazy-balancer-v2/caddydeps

go 1.26.0

// 该模块不提供任何功能代码，只声明镜像扫描要求的最低依赖版本（floor）。
// 实际约束机制分两层：
//  1. MVS floor：下方 require 是构建图的版本下限——其他依赖要求更低版本时
//     取高者；当前 Caddy v2.11.9 的传递图为 cel.dev/cel-go 0.32.0、grpc
//     1.83.2（两者与本 floor 等值），go-jose/v4 4.1.6、x/net 0.60.0、
//     x/crypto 0.57.0、klauspost/compress 1.20.1、otel 1.46.0（低于本 floor）。
//     因此下方 11 条 require（7 个模块族：cel-go / go-jose / otel / x-crypto /
//     x-net / grpc / klauspost-compress；otel 族含 otel 本体 + exporters×2 +
//     metric + trace 五个独立 require）今日为 2 等值 + 9 抬升——抬升项
//     必须盖过上游传递图：go-jose/v4 4.1.6→4.1.9（2026-12-02 用户指示，含 10-30
//     五项安全修复）、x/net 0.60→0.64、x/crypto 0.57→0.60（2026-12-20 用户指示，
//     CVE 修复下限；根模块与 caddygeoip/caddyl4sec/wafiplist 同代次跟进）、compress
//     1.20.1→1.20.2 是漏洞修复下限；otel 族当前 floor 1.48.0 为 CVE-2026-162186
//     修复升级（OTLP 重试预算溢出绕过；1.46→1.47 为 2026-11-30 升级）。根模块与
//     caddygeoip/caddyl4sec/lbhuman/lbreqmon 四个插件 go.mod 同步抬高 6 个 OTLP
//     导出器与核心/sdk：sdk / sdk/metric / sdk/log / log / 全部 trace、metric
//     导出器 1.48.0，otlplog 导出器 0.24.0；prometheus/stdout/contrib 非 OTLP
//     模块维持原版本（与新 sdk 编译兼容已实测）。otlp*grpc/http 导出器会经 MVS
//     把构建图 grpc 从 floor 1.83.2 进一步抬至 1.85.0（满足下限断言）。
//     维护 floor 时五个 otel 子模块必须同代次一起改，漏改其一即族内版本分裂。
//  2. 构建期断言：Dockerfile 的 `go version -m` 检查（阈值是最低版本下限 floor，
//     下方 require 及 MVS 解析出的实际版本均不得低于该阈值，允许高于阈值）才是
//     实际门禁——低于阈值直接失败。断言另含 github.com/corazawaf/coraza/v3
//     的区间 [v3.8.1, v3.9)：安全拦截判定依赖 coraza tx.ID 长度=16，该 pin 在
//     各 go.mod（根模块/caddygeoip/wafiplist），不是本模块的 floor。
// go.step.sm/crypto **不得**抬到 v0.92.x：v0.92.1 的 jose 包改用 go-jose/v4，但 Caddy 2.11.9
// 钉的 smallstep/certificates v0.30.2 对它编译失败（jose.Expected.Audience 字段、
// jwt.Builder.CompactSerialize 已移除；2026-12-02 实测）。因此 Caddy 二进制里 go-jose
// v3（step crypto v0.91.0 的 jose 包）与 v4 并存是上游现状，要等 certificates/Caddy 发版
// 对齐后才能统一到 v4；本 floor 只管 v4（经 go-oidc 的链），v3 维持上游 3.0.5。
//
// cel-go：Caddy v2.11.9 的 celmatcher 依赖 **cel.dev/cel-go v0.32.0**（模块
// 路径自上游切换后为 cel.dev/cel-go；github.com/google/cel-go 是另一个独立
// 模块路径——require 旧路径不参与本依赖图的 MVS，等于空转）。调整下方 require
// 时同步 Dockerfile 断言阈值。
//
// go.sum 的消费面：本模块经 `--with lazy-balancer-v2/caddydeps=./caddydeps`
// 参与 xcaddy 构建时是**本地替换目标**，依赖校验走构建主模块的 go.sum，本文件
// 的 go.sum 不参与构建；本包无导入，逐模块 go vet/go test 也不读它。它只服务
// 本模块自身的显式依赖操作（go mod download / go mod verify），保持与本模块
// require 代次一致即可——新增或升级 require 后执行 `go mod download` 刷新。
require (
	cel.dev/cel-go v0.32.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/klauspost/compress v1.20.2
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.48.0
	go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp v1.48.0
	go.opentelemetry.io/otel/metric v1.48.0
	go.opentelemetry.io/otel/trace v1.48.0
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.64.0
	google.golang.org/grpc v1.85.0
)
