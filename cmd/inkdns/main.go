// 墨析 InkDNS：阿里云云解析管理 + 一键同步。
// 只绑飞牛统一网关 Unix socket（信任身份头，仅管理员），不监听 TCP、无密码。
// AccessKey 加密保存在应用数据目录。启动原则：依赖失败不退出，socket 后台重试。
package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/steven754/InkDNS/internal/store"
	"github.com/steven754/InkDNS/internal/web"
)

const version = "0.1.2"

func main() {
	log.SetFlags(log.LstdFlags)
	dataDir := envOr("INK_DATA", "./data")
	socketPath := os.Getenv("INK_SOCKET")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Printf("警告：数据目录 %s 创建失败：%v", dataDir, err)
	}
	h := web.New(store.New(dataDir), version)
	log.Printf("墨析 InkDNS %s 启动：uid=%d 数据目录=%s", version, os.Getuid(), dataDir)
	if socketPath != "" {
		mux := http.NewServeMux()
		h.Register(mux, "/app/inkdns")
		go serveUnixWithRetry(socketPath, web.RecoverMiddleware(web.GatewayMiddleware(mux)))
	} else {
		log.Printf("警告：未设置 INK_SOCKET，统一网关入口未启用，应用将无法打开（检查 cmd/main 环境变量）")
	}
	select {}
}

func serveUnixWithRetry(socketPath string, handler http.Handler) {
	for {
		_ = os.Remove(socketPath)
		ln, err := net.Listen("unix", socketPath)
		if err != nil {
			log.Printf("警告：飞牛统一网关 Unix Socket %s 创建失败：%v（5 秒后重试）", socketPath, err)
			time.Sleep(5 * time.Second)
			continue
		}
		_ = os.Chmod(socketPath, 0o666)
		log.Printf("飞牛统一网关入口：Unix Socket %s，前缀 /app/inkdns", socketPath)
		if err := http.Serve(ln, handler); err != nil {
			log.Printf("警告：网关服务中断：%v（5 秒后重新监听）", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
