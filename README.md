# gscan

一个基于 Go 的网站指纹扫描器，支持类似 dddd 的表达式规则。

## 功能

- 输入单个 URL 或文件批量扫描
- 抓取 `status/title/server/content-type`
- 计算 `body_hash`、`icon_hash`（mmh3）
- 支持从 YAML 加载指纹规则（默认 `config/finger.yaml`）
- 支持逻辑表达式：`&&` / `||` / `!` / 括号

## 使用

```bash
go run ./cmd/gscan -u https://example.com
```

指定指纹库：

```bash
go run ./cmd/gscan -u https://example.com -fy config/finger.yaml
```

批量扫描：

```bash
go run ./cmd/gscan -f targets.txt -c 20 -timeout 10
```

## 规则字段与语法

支持字段：

- `header` / `body` / `server` / `title` / `cert`
- `port` / `protocol` / `path`
- `body_hash` / `icon_hash`
- `status` / `content_type` / `banner`

支持操作符：

- 字符串：`=`（包含）、`!=`（不包含）、`==`（相等）、`~=`（正则）
- 数值：`=`, `!=`, `==`, `>=`, `<=`, `>`, `<`

表达式示例：

```yaml
Demo:
  - 'title~="admin" && status="200"'
  - 'server="nginx" && body!="error"'
```

> 说明：示例中未内置 `Fortinet-sslvpn: body="fgt_lang" && body="/sslvpn/portal.html"` 规则。
