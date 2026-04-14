#include "udp.h"

#include "icmp.h"
#include "ip.h"
#include "net.h"
#include "utils.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#ifdef STATS_ENABLE
#include "stats.h"
#endif

/**
 * @brief udp处理程序表
 *
 */
map_t udp_table;

/**
 * @brief 处理一个收到的udp数据包
 *
 * @param buf 要处理的包
 * @param src_ip 源ip地址
 */
void udp_in(buf_t *buf, uint8_t *src_ip) {
    printf("[DEBUG] udp_in: buf->len=%zu\n", buf->len);
    // Step1: 包检查
    if (buf->len < sizeof(udp_hdr_t)) {
        printf("[DEBUG] udp_in: packet too short\n");
        return;
    }
    
    udp_hdr_t *hdr = (udp_hdr_t *)buf->data;
    
    uint16_t udp_total_len = swap16(hdr->total_len16);
    if (buf->len < udp_total_len) {
        printf("[DEBUG] udp_in: buf->len < udp_total_len\n");
        return;
    }
    
    // 去除多余的填充数据（如果有）
    if (buf->len > udp_total_len) {
        buf_remove_padding(buf, buf->len - udp_total_len);
        hdr = (udp_hdr_t *)buf->data; // 重新获取指针
    }
    
    // Step2: 重新计算校验和
    // 把首部里的校验和转换成主机字节序保存
    uint16_t temp_checksum = swap16(hdr->checksum16);
    hdr->checksum16 = 0;
    // 计算真实的校验和
    uint16_t computed = transport_checksum(NET_PROTOCOL_UDP, buf, src_ip, net_if_ip);
    hdr = (udp_hdr_t *)buf->data;  // 重新获取指针
    printf("[DEBUG] udp_in: temp_checksum=0x%04x, computed=0x%04x\n", temp_checksum, computed);
    // 比较（两边都是主机字节序的值）
    if (temp_checksum != computed) {
        printf("[DEBUG] udp_in: checksum mismatch, dropping packet\n");
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_UDP);
#endif
        return;
    }
    
    // Step3: 查询处理函数
    uint16_t dst_port = swap16(hdr->dst_port16);
    uint16_t src_port = swap16(hdr->src_port16);
    printf("[DEBUG] udp_in: dst_port=%d, src_port=%d\n", dst_port, src_port);
    
#ifdef STATS_ENABLE
    // 统计接收的UDP包
    size_t data_len = buf->len - sizeof(udp_hdr_t);
    stats_inc_rx(STATS_PROTO_UDP, data_len);
#endif
    
    udp_handler_t *handler = (udp_handler_t *)map_get(&udp_table, &dst_port);
    
    // Step4: 处理未找到处理函数的情况
    if (handler == NULL) {
        printf("[DEBUG] udp_in: no handler found for port %d\n", dst_port);
#ifdef STATS_ENABLE
        stats_inc_dropped(STATS_PROTO_UDP);
#endif
        buf_add_header(buf, sizeof(ip_hdr_t));
        icmp_unreachable(buf, src_ip, ICMP_CODE_PORT_UNREACH);
        return;
    }
    
    // Step5: 调用处理函数
    printf("[DEBUG] udp_in: calling handler\n");
    buf_remove_header(buf, sizeof(udp_hdr_t));
    (*handler)(buf->data, buf->len, src_ip, src_port);
    printf("[DEBUG] udp_in: handler returned\n");
}

/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的包
 * @param src_port 源端口号
 * @param dst_ip 目的ip地址
 * @param dst_port 目的端口号
 */
void udp_out(buf_t *buf, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    printf("[DEBUG] udp_out: src_port=%d, dst_port=%d, buf->len=%zu\n", src_port, dst_port, buf->len);
    // Step1: 添加UDP报头
    buf_add_header(buf, sizeof(udp_hdr_t));
    
    // Step2: 填充UDP首部字段
    udp_hdr_t *hdr = (udp_hdr_t *)buf->data;
    hdr->src_port16 = swap16(src_port);
    hdr->dst_port16 = swap16(dst_port);
    hdr->total_len16 = swap16(buf->len);
    hdr->checksum16 = 0;
    
    // Step3: 计算并填充校验和
    uint16_t checksum = transport_checksum(NET_PROTOCOL_UDP, buf, net_if_ip, dst_ip);
    hdr = (udp_hdr_t *)buf->data;  // 重新获取指针
    // transport_checksum 返回的是"主机字节序的数值"，写回 UDP 头部时要转成网络字节序
    hdr->checksum16 = swap16(checksum);
    printf("[DEBUG] udp_out: checksum=0x%04x, total_len=%d\n", checksum, swap16(hdr->total_len16));
    
    // Step4: 发送UDP数据报
#ifdef STATS_ENABLE
    // 统计发送的UDP包
    size_t data_len = buf->len - sizeof(udp_hdr_t);
    stats_inc_tx(STATS_PROTO_UDP, data_len);
#endif
    ip_out(buf, dst_ip, NET_PROTOCOL_UDP);
    printf("[DEBUG] udp_out: after ip_out\n");
}

/**
 * @brief 初始化udp协议
 *
 */
void udp_init() {
    map_init(&udp_table, sizeof(uint16_t), sizeof(udp_handler_t), 0, 0, NULL, NULL);
    net_add_protocol(NET_PROTOCOL_UDP, udp_in);
}

/**
 * @brief 打开一个udp端口并注册处理程序
 *
 * @param port 端口号
 * @param handler 处理程序
 * @return int 成功为0，失败为-1
 */
int udp_open(uint16_t port, udp_handler_t handler) {
    return map_set(&udp_table, &port, &handler);
}

/**
 * @brief 关闭一个udp端口
 *
 * @param port 端口号
 */
void udp_close(uint16_t port) {
    map_delete(&udp_table, &port);
}

/**
 * @brief 发送一个udp包
 *
 * @param data 要发送的数据
 * @param len 数据长度
 * @param src_port 源端口号
 * @param dst_ip 目的ip地址
 * @param dst_port 目的端口号
 */
void udp_send(uint8_t *data, uint16_t len, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    printf("[DEBUG] udp_send: len=%d, src_port=%d, dst_port=%d\n", len, src_port, dst_port);
    buf_init(&txbuf, len);
    memcpy(txbuf.data, data, len);
    udp_out(&txbuf, src_port, dst_ip, dst_port);
    printf("[DEBUG] udp_send: after udp_out\n");
}