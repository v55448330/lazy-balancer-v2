package notify

// 启动事件接线：完成事实只在「监听建立、服务就绪」后发一次（幂等守卫——
// 进程内不存在第二个合法完成点，重复调用静默忽略）；启动失败路径发异常事件
// 携带原因摘要。启动失败发布是同步分发（见 PublishStartupAbnormal）：不依赖
// 分发循环存活，绝不影响失败退出路径；库未装配时由 dispatch 的降级分支留痕。

import (
	"sync/atomic"
	"time"
)

// startupCompletedSent 完成事件幂等标记（进程生命周期一次）。
var startupCompletedSent atomic.Bool

// PublishStartupCompleted 服务就绪后发布启动完成（仅首次生效）。
func PublishStartupCompleted(addr string) {
	if !startupCompletedSent.CompareAndSwap(false, true) {
		return
	}
	Publish(Event{Type: EvtStartupCompleted, Fields: map[string]string{"1": addr}})
}

// PublishStartupAbnormal 启动失败路径发布启动异常（reason=错误摘要）。
//
// 同步分发、不经异步队列：启动失败是进程最后一条事件，而 Stop 的分发循环
// 「关停优先」——Stop 后 Publish 只会把事件留在无消费者的缓冲通道里随进程
// 回收，sys.startup_abnormal 永不落库。本函数在调用方（run 的启动失败收尾
// defer）里于 db.Close 之前执行（defer LIFO：cleanup 的 notify.Stop() 先跑）：
// 主节点/单机直接走 dispatch 落 pending 行；从节点同步落转发 spool——彼时
// 转发 worker 虽未被显式停止，但转发主节点的 POST 无整体超时，helper 进程
// 随 runMain 返回立即 os.Exit，在途异步入队的事件走不到「失败落 spool」分支，
// 停机路径必须自己触盘（spoolClusterEvent 停机允许阻塞；文件由下次启动的
// spool 重传循环在主节点可达后转发，不静默丢）。
func PublishStartupAbnormal(reason string) {
	evt := Event{Type: EvtStartupAbnormal, Fields: map[string]string{"1": reason}}
	if evt.Time.IsZero() {
		evt.Time = time.Now()
	}
	noteAuthEvent(evt.Type)
	if forward, _ := shouldForwardClusterEvent(evt); forward {
		spoolClusterEvent(evt)
		return
	}
	if evt.Node == "" {
		evt.Node = MasterNodeLabel()
	}
	dispatch(evt)
}
