#include "net.h"

#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "tcp.h"
#include "udp.h"
#ifdef STATS_ENABLE
#include "stats.h"
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#include <sys/time.h>
#endif
#endif

/**
 * @brief 协议表 <协议号,处理程序>的容器
 *
 */
map_t net_table;

/**
 * @brief 网卡MAC地址
 *
 */
uint8_t net_if_mac[NET_MAC_LEN] = NET_IF_MAC;

/**
 * @brief 网卡IP地址
 *
 */
uint8_t net_if_ip[NET_IP_LEN] = NET_IF_IP;

/**
 * @brief 网卡接收和发送缓冲区
 *
 */
buf_t rxbuf, txbuf;  // 一个buf足够单线程使用

/**
 * @brief 初始化协议栈
 *
 */
int net_init() {
    map_init(&net_table, sizeof(uint16_t), sizeof(net_handler_t), 0, 0, NULL, NULL);
    if (driver_open() == -1)
        return -1;
    ethernet_init();
    arp_init();
    ip_init();
#ifdef ICMP
    icmp_init();
#endif
#ifdef UDP
    udp_init();
#endif
#ifdef TCP
    tcp_init();
#endif
#ifdef STATS_ENABLE
    stats_init();
    // 初始化后立即导出一次，确保文件被创建
    stats_export_json(stats_get_filename());
#endif
    return 0;
}

/**
 * @brief 向协议栈注册一个协议
 *
 * @param protocol 协议号
 * @param handler 该协议的in处理程序
 */
void net_add_protocol(uint16_t protocol, net_handler_t handler) {
    map_set(&net_table, &protocol, &handler);
}

/**
 * @brief 向协议栈的上层协议传递数据包
 *
 * @param buf 要传递的数据包
 * @param protocol 上层协议号
 * @param src 源的本层协议地址，如mac或ip地址
 * @return int 成功为0，失败为-1
 */
int net_in(buf_t *buf, uint16_t protocol, uint8_t *src) {
    net_handler_t *handler = map_get(&net_table, &protocol);
    if (handler) {
        (*handler)(buf, src);
        return 0;
    }
    return -1;
}

/**
 * @brief 一次协议栈轮询
 *
 */
void net_poll() {
    ethernet_poll();
#ifdef STATS_ENABLE
    // 每0.1秒（100毫秒）导出一次统计数据，1分钟600个数据点
    #ifdef _WIN32
    // Windows使用GetTickCount（毫秒精度）
    static DWORD last_export_tick = 0;
    DWORD current_tick = GetTickCount();
    DWORD elapsed_ms = current_tick - last_export_tick;
    
    // 每100毫秒导出一次，或首次运行
    if (elapsed_ms >= 1 || last_export_tick == 0) {
        stats_export_json(stats_get_filename());
        last_export_tick = current_tick;
    }
    #else
    // Linux使用clock_gettime（毫秒精度）
    static struct timespec last_export_ts = {0, 0};
    struct timespec current_ts;
    clock_gettime(CLOCK_MONOTONIC, &current_ts);
    
    long elapsed_ms = 0;
    if (last_export_ts.tv_sec != 0 || last_export_ts.tv_nsec != 0) {
        elapsed_ms = (current_ts.tv_sec - last_export_ts.tv_sec) * 1000 +
                     (current_ts.tv_nsec - last_export_ts.tv_nsec) / 1000000;
    }
    
    // 每100毫秒导出一次，或首次运行
    if (elapsed_ms >= 1 || (last_export_ts.tv_sec == 0 && last_export_ts.tv_nsec == 0)) {
        stats_export_json(stats_get_filename());
        last_export_ts = current_ts;
    }
    #endif
#endif
}