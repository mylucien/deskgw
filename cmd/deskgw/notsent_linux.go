//go:build linux

package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// setNoSentLowat 限制内核 TCP 发送队列里「还没发出去」的字节数。
//
// Linux 默认让内核按拥塞窗口自动调这个值，满载时能到几 MB。远程桌面这类
// 场景下，几 MB 意味着应用层 write 早就返回成功、数据其实还堵在内核里，
// 等链路恢复后一起冲出去——画面表现为「慢半拍」，而网关的队列统计一片
// 正常，因为积压根本不在应用层。
//
// 值不能太小：压到 128KiB 时，慢客户端上内核队列一满 write 立刻阻塞，积压
// 全被推回应用层，一帧大关键帧就能把写卡住上秒（0.3.42 的卡顿与此有关）。
// 512KiB 是折中：压住延迟，又留出吸收一帧的余量。
func setNoSentLowat(c net.Conn, n int) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		// 老内核（< 4.6）不认这个选项，失败就算了，不影响服务。
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
	})
}
