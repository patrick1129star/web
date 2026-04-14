#include "arp.h"

#include "ethernet.h"
#include "net.h"
#ifdef STATS_ENABLE
#include "stats.h"
#endif

#include <stdio.h>
#include <string.h>
/**
 * @brief 初始的arp包
 *
 */
static const arp_pkt_t arp_init_pkt = {
    .hw_type16 = swap16(ARP_HW_ETHER),
    .pro_type16 = swap16(NET_PROTOCOL_IP),
    .hw_len = NET_MAC_LEN,
    .pro_len = NET_IP_LEN,
    .sender_ip = NET_IF_IP,
    .sender_mac = NET_IF_MAC,
    .target_mac = {0}};

/**
 * @brief arp地址转换表，<ip,mac>的容器
 *
 */
map_t arp_table;

/**
 * @brief arp buffer，<ip,buf_t>的容器
 *
 */
map_t arp_buf;

/**
 * @brief 打印一条arp表项
 *
 * @param ip 表项的ip地址
 * @param mac 表项的mac地址
 * @param timestamp 表项的更新时间
 */
void arp_entry_print(void *ip, void *mac, time_t *timestamp) {
    printf("%s | %s | %s\n", iptos(ip), mactos(mac), timetos(*timestamp));
}

/**
 * @brief 打印整个arp表
 *
 */
void arp_print() {
    printf("===ARP TABLE BEGIN===\n");
    map_foreach(&arp_table, arp_entry_print);
    printf("===ARP TABLE  END ===\n");
}

/**
 * @brief 发送一个arp请求
 *
 * @param target_ip 想要知道的目标的ip地址
 */
void arp_req(uint8_t *target_ip) {
    // TO-DO
    buf_init(&txbuf, ETHERNET_MIN_TRANSPORT_UNIT - 18);
    arp_pkt_t *pkt = (arp_pkt_t *)txbuf.data;
    pkt->hw_type16 = swap16((uint16_t)ARP_HW_ETHER);
    pkt->pro_type16 = swap16((uint16_t)NET_PROTOCOL_IP);
    pkt->hw_len = (uint8_t)6;
    pkt->pro_len = (uint8_t)4;
    pkt->opcode16 = swap16((uint16_t)ARP_REQUEST);
    uint8_t pkt_target_mac[NET_MAC_LEN] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    memcpy(pkt->sender_mac, net_if_mac, NET_MAC_LEN);
    memcpy(pkt->sender_ip, net_if_ip, NET_IP_LEN);
    memcpy(pkt->target_mac, pkt_target_mac, NET_MAC_LEN);
    memcpy(pkt->target_ip, target_ip, NET_IP_LEN);
    buf_add_padding(&txbuf, 18);
#ifdef STATS_ENABLE
    stats_inc_tx(STATS_PROTO_ARP, txbuf.len);
#endif
    ethernet_out(&txbuf, ether_broadcast_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 发送一个arp响应
 *
 * @param target_ip 目标ip地址
 * @param target_mac 目标mac地址
 */
void arp_resp(uint8_t *target_ip, uint8_t *target_mac) {
    // TO-DO
    buf_init(&txbuf, ETHERNET_MIN_TRANSPORT_UNIT - 18);
    arp_pkt_t *pkt = (arp_pkt_t *)txbuf.data;
    pkt->hw_type16 = swap16((uint16_t)ARP_HW_ETHER);
    pkt->pro_type16 = swap16((uint16_t)NET_PROTOCOL_IP);
    pkt->hw_len = (uint8_t)6;
    pkt->pro_len = (uint8_t)4;
    pkt->opcode16 = swap16((uint16_t)ARP_REPLY);
    memcpy(pkt->sender_mac, net_if_mac, NET_MAC_LEN);
    memcpy(pkt->sender_ip, net_if_ip, NET_IP_LEN);
    memcpy(pkt->target_mac, target_mac, NET_MAC_LEN);
    memcpy(pkt->target_ip, target_ip, NET_IP_LEN);
    buf_add_padding(&txbuf, 18);
#ifdef STATS_ENABLE
    stats_inc_tx(STATS_PROTO_ARP, txbuf.len);
#endif
    ethernet_out(&txbuf, target_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void arp_in(buf_t *buf, uint8_t *src_mac) {
    // TO-DO
    if (buf->len < sizeof(arp_pkt_t)) {
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_ARP);
#endif
        return;
    }
#ifdef STATS_ENABLE
    stats_inc_rx(STATS_PROTO_ARP, buf->len);
#endif
    arp_pkt_t *arp_pkt = (arp_pkt_t *)buf->data;
    // 检查硬件类型
    if (swap16(arp_pkt->hw_type16) != ARP_HW_ETHER) {
        printf("Invalid hardware type");
        return;
    }
    // 检查协议类型
    if (swap16(arp_pkt->pro_type16) != NET_PROTOCOL_IP) {
        printf("Invalid protocol type.");
        return;
    }
    // 检查硬件地址长度
    if (arp_pkt->hw_len != NET_MAC_LEN) {
        printf("Invalid hardware address length.");
        return;
    }
    // 检查协议地址长度
    if (arp_pkt->pro_len != NET_IP_LEN) {
        printf("Invalid protocol address length.");
        return;
    }
    // 检查操作类型
    if (swap16(arp_pkt->opcode16) != ARP_REQUEST && swap16(arp_pkt->opcode16) != ARP_REPLY) {
        printf("Invalid operation code.");
        return;
    }
    map_set(&arp_table, arp_pkt->sender_ip, arp_pkt->sender_mac);
    buf_t *arp_buf_huancun = map_get(&arp_buf, arp_pkt->sender_ip);
    if (arp_buf_huancun == NULL) {
        if (swap16(arp_pkt->opcode16) == ARP_REQUEST && (memcmp(arp_pkt->target_ip, net_if_ip, NET_IP_LEN) == 0)) {
            arp_resp(arp_pkt->sender_ip, arp_pkt->sender_mac);
        }
    } else {
        ethernet_out(arp_buf_huancun, arp_pkt->sender_mac, NET_PROTOCOL_IP);
        map_delete(&arp_buf, arp_pkt->sender_ip);
    }
}

/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void arp_out(buf_t *buf, uint8_t *ip) {
    // TO-DO
    arp_pkt_t *arp_pkt = (arp_pkt_t *)buf->data;
    uint8_t *mac = map_get(&arp_table, ip);
    if (mac != NULL) {
        ethernet_out(buf, mac, NET_PROTOCOL_IP);
    } else {
        if (map_get(&arp_buf, ip) != NULL) {
            return;
        } else {
            map_set(&arp_buf, ip, buf);
            arp_req(ip);
        }
    }
}

/**
 * @brief 初始化arp协议
 *
 */
void arp_init() {
    map_init(&arp_table, NET_IP_LEN, NET_MAC_LEN, 0, ARP_TIMEOUT_SEC, NULL, NULL);
    map_init(&arp_buf, NET_IP_LEN, sizeof(buf_t), 0, ARP_MIN_INTERVAL, NULL, buf_copy);
    net_add_protocol(NET_PROTOCOL_ARP, arp_in);
    arp_req(net_if_ip);
}