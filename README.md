# DNS 转发器

基于 Go 的 DNS 转发服务，支持 UDP/TCP、缓存和按域名选择上游。

## 运行

首次运行时复制模板，再根据环境编辑 `config.yaml`：

```sh
cp -n config-example.yaml config.yaml
go run . --config config.yaml --port 5353
```

可使用 `--listen` 覆盖监听地址；省略 `--port` 时使用配置端口。构建可执行文件：`go build -o dns-forwarder .`。

运行 `make linux` 交叉编译 Linux amd64、arm64、loong64、riscv64、ppc64le 和 s390x；也可使用 `make amd64` 等命令单独构建。

使用 systemd 时，将 `dns-forwarder.service` 中的 `/path/to/dns-forwarder` 替换为实际目录，再安装服务文件。

## 配置

- `upstream.mode`：`static` 使用配置的服务器；`dhcp` 和 `auto` 优先读取 `/etc/resolv.conf`，不可用时回退到配置的服务器。上游支持 `udp://` 和 `tcp://`。
- `forwards` 为域名指定上游。`file` 指向每行一个域名的文本文件，也可用 `domains` 直接列出域名；相对路径以配置文件目录为基准。普通域名匹配自身及子域名，`*.example.com` 只匹配子域名。
- `cache` 控制缓存，TTL 单位为秒。`log_level` 支持 `info` 和 `debug`。

Linux 下执行 `kill -HUP <pid>` 重新加载配置并清空缓存；监听地址、端口、协议及日志文件变更需要重启。
