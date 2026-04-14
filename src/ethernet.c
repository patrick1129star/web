#include "ethernet.h"

#include "arp.h"
#include "driver.h"
#include "ip.h"
#include "utils.h"
#ifdef STATS_ENABLE
#include "stats.h"
#endif
/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 */

void ethernet_in(buf_t *buf)
{
    // Step1: 数据长度检查
    if (buf->len < sizeof(ether_hdr_t)) {
        return; // 丢弃数据包
    }
    
    // 解析以太网头部
    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    
    // 检查目的MAC地址是否为本机MAC地址或广播地址
    uint8_t broadcast_mac[NET_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    
    if (memcmp(hdr->dst, net_if_mac, NET_MAC_LEN) != 0 && 
        memcmp(hdr->dst, broadcast_mac, NET_MAC_LEN) != 0) {
#ifdef STATS_ENABLE
        stats_inc_dropped(STATS_PROTO_IP);
#endif
        return; // 丢弃数据包
    }
    
    // Step2: 移除以太网包头
    buf_remove_header(buf, sizeof(ether_hdr_t));
    
    // Step3: 向上层传递数据包
    uint16_t protocol = swap16(hdr->protocol16);
    
#ifdef STATS_ENABLE
    // 统计接收的ARP包
    if (protocol == NET_PROTOCOL_ARP) {
        stats_inc_rx(STATS_PROTO_ARP, buf->len);
    }
    // 统计接收的IP包
    else if (protocol == NET_PROTOCOL_IP) {
        stats_inc_rx(STATS_PROTO_IP, buf->len);
    }
#endif
    
    // 修改这行：添加第三个参数（源MAC地址）
    net_in(buf, protocol, hdr->src);  // 注意：添加了 hdr->src 作为第三个参数
}
/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param mac 目标MAC地址
 * @param protocol 上层协议
 */
void ethernet_out(buf_t *buf, const uint8_t *mac, net_protocol_t protocol)
{
    // Step1: 数据长度检查与填充
    // 以太网帧最小长度为64字节，头部14字节 + 数据46字节 + FCS 4字节
    // 如果数据长度不足46字节，需要填充到46字节
    if (buf->len < 46) {
        buf_add_padding(buf, 46 - buf->len);
    }
    
    // Step2: 添加以太网包头
    buf_add_header(buf, sizeof(ether_hdr_t));
    
    // Step3: 填写以太网包头字段
    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    
    // 填写目的MAC地址
    memcpy(hdr->dst, mac, NET_MAC_LEN);
    
    // Step4: 填写源MAC地址（本机MAC地址）
    memcpy(hdr->src, net_if_mac, NET_MAC_LEN);
    
    // Step5: 填写协议类型，注意转换为网络字节序（大端）
    hdr->protocol16 = swap16(protocol);
    
#ifdef STATS_ENABLE
    // 统计发送的ARP包
    if (protocol == NET_PROTOCOL_ARP) {
        stats_inc_tx(STATS_PROTO_ARP, buf->len);
    }
    // 统计发送的IP包
    else if (protocol == NET_PROTOCOL_IP) {
        stats_inc_tx(STATS_PROTO_IP, buf->len);
    }
#endif
    
    // Step6: 发送数据帧
    driver_send(buf);
}
/**
 * @brief 初始化以太网协议
 *
 */
void ethernet_init() {
    buf_init(&rxbuf, ETHERNET_MAX_TRANSPORT_UNIT + sizeof(ether_hdr_t));
}

/**
 * @brief 一次以太网轮询
 *
 */
void ethernet_poll() {
    if (driver_recv(&rxbuf) > 0)
        ethernet_in(&rxbuf);
}
