# Dia 自动注册脚本（ScriptCat）

在 dia2api 网页「账号 → 自动注册」点按钮后，脚本自动完成：生成邮箱 → 拿登录链接 → 注册 → 取验证码 → 回传 token → 清 cookie → 继续下一个。

## 使用前必须改脚本

脚本不自带邮箱服务，直接装上去不会跑。编辑 `dia-register.user.js`，改这几处：

```js
const API_BASE = 'http://127.0.0.1:28190';  // 自己的 dia2api 地址

// 必填：返回本次注册要用的邮箱，不能为空
function getEmail() {
    return '';
}

// 必填：收信 API，形如 https://.../mails，支持 ?to=<email>
const MAIL_API = '';
```

- `getEmail()` 返回空则脚本不启动。
- `MAIL_API` 留空则跳过自动取码，需要手动填码。

## 收件：改域名要同时改 @connect

收件地址换了域名，除了 `MAIL_API`，还要在脚本头部 `@connect` 里加这个域名，否则 ScriptCat 会报 `hostname must be in the definition of connect` 并拒绝请求：

```js
// @connect     你的收信域名
```

脚本已带 `@connect *` 兜底；如果要收紧权限，删掉 `@connect *`，逐个列出实际用到的域名。

收件解析抽成了两个函数，要换邮件服务只改这两个：

```js
// 拉邮件列表，回调 [{from, subject, text}]
function fetchMails(email, cb) { ... }

// 从邮件里取 6 位验证码
function fetchCode(email, cb) { ... }
```

- `fetchMails` 负责请求和拆包，回调统一成 `[{from, subject, text}]`。
- `fetchCode` 只做过滤和正则：`from` 含 `atlassian`，正文去掉 URL 和常见英文词后匹配 `\b([A-Z0-9]{6})\b`。
- 换成自己的接口时，只需要在 `fetchMails` 里把返回结果映射成同样的结构，`fetchCode` 不用动。

## 安装

改完先 `node --check dia-register.user.js` 确认语法，再在 ScriptCat 里新建脚本粘贴源码，保存启用，刷新 dia2api 网页。

网页会检测脚本是否安装：未安装时点「开始自动注册」提示手动安装；安装后刷新自动生效。

## 流程

1. dia2api 页注入「自动注册」按钮；点击后调 `/auth/method` 拿完整注册链接并 `window.open`。
2. 新页面从 URL 读邮箱（signup 页 `email` 参数 / OTP 页 token JWT 的 `sub` / 回跳页 `window.name`）。
3. signup 首屏点「继续」（遇到可见 reCAPTCHA 会提示用户手动完成，完成后自动重试）。
4. OTP 页从 `MAIL_API` 取验证码，逐格填入 6 个输入框并点确认。
5. welcome 页填密码/全名并创建账号。
6. 回跳 `auth.diabrowser.com/sso?code=...` 自动调 `/auth/complete` 导入。
7. 导入成功或失败都在这个最终授权页顶部弹出提示；成功时点「继续下一个」直接开下一轮，失败时只显示原因。
8. 导入成功会清 Atlassian/Dia cookie。

## 注意

- 版本 1.0，控制台日志前缀 `[Dia注册机]`。
- 登录不会吊销已有 token，只有退出登录才会。
