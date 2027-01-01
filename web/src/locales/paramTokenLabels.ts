// 参数枚举令牌 → 各语言字段标签（按词条键登记，供 apiMessageText 解析逗号分隔字段键）。
export const PARAM_TOKEN_LABELS: Readonly<Record<string, Readonly<Record<string, { readonly 'zh-CN': string; readonly en: string }>>>> = {
  'user.oidcManagedFieldsReadOnly': {
    username: { 'zh-CN': '用户名', en: 'username' },
    display_name: { 'zh-CN': '显示名', en: 'display name' },
    password: { 'zh-CN': '密码', en: 'password' },
  },
}
