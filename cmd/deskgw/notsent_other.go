//go:build !linux

package main

import "net"

// setNoSentLowat 只在 Linux 上有效：TCP_NOTSENT_LOWAT 是 Linux 的扩展，
// macOS 与 Windows 没有等价开关（Windows 上对应的 SIO_IDEAL_SEND_BACKLOG
// 要用 WSAIoctl，这里不做）。
func setNoSentLowat(net.Conn, int) {}
