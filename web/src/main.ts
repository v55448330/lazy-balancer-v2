import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import { i18n } from './i18n/index'
import { loadBranding } from './utils/branding'
import { reportGlobalError } from './utils/globalError'
import 'element-plus/es/components/message/style/css'
import 'element-plus/es/components/message-box/style/css'
import './styles/main.css'

const app = createApp(App)
const pinia = createPinia()

// 全局渲染错误兜底：未捕获异常/Promise 拒绝不得静默吞掉（面板表现是
// 「点了没反应」且无任何留痕）。此处只留痕不恢复——局部错误边界仍由
// AsyncPageError（异步页面加载）与各调用点自己的 try/catch 承担。
// 错误对象原样透传（保留 stack），info 单独成参——拼成一行字符串会丢掉
// 组件栈/调用栈，两条入口（渲染/rejection）的诊断能力必须一致。
app.config.errorHandler = (err, _instance, info) => reportGlobalError('render', err, info)
window.addEventListener('unhandledrejection', (event) => reportGlobalError('unhandledrejection', event.reason))

app.use(pinia)
app.use(i18n)
// 表单 label 宽度：全语言固定两档 112/144（DESIGN_SPEC §27 / DS-IN-2 标签口径），
// 英文长标签按整词折行（最多 2 行），不再按语言运行时加宽——$flw helper 已删除
// （B3 表单批：语言无关的宽度档由机制保证，`data-locale` 只影响文案不改变布局）。
// 首屏优先：branding 是装饰性请求（含 30s 全局超时），
// 原 `void loadBranding().finally(() => app.mount('#app'))` 让后端抖动/超时
// 时白屏最长 30s。现先挂载（品牌名/版本到达后由响应式状态自然刷新）。
app.mount('#app')
void loadBranding()
