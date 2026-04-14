#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"
#include "map.h"
#ifdef STATS_ENABLE
#include "stats.h"
#endif
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

// IP重组状态表：key = src_ip(4) + dst_ip(4) + id(2) = 10字节
#define IP_REASSEMBLY_KEY_LEN 10

// IP重组缓冲区最大数量
#define MAX_REASSEMBLY_BUFS 32

// 全局的IP重组状态表
static map_t ip_reassembly_map;

/**
 * @brief 比较IP重组键
 */
static int ip_reassembly_key_compare(const void *a, const void *b, size_t n) {
    return memcmp(a, b, n);
}

/**
 * @brief IP重组条目的构造函数
 * 注意：不能清空指针字段，因为 map 内部存储的是 entry 的副本，
 * 清空会导致状态丢失（如 has_first、ip_header 等）
 */
static void ip_fragment_entry_constructor(void *dst, const void *src, size_t len) {
    // 直接复制整个结构体，包括所有字段（指针字段会被复制，但指向同一块内存）
    memcpy(dst, src, sizeof(ip_fragment_entry_t));
    // 注意：不清空指针字段，保持状态一致性
}

/**
 * @brief 构建IP重组键：src_ip + dst_ip + id
 * 注意：id 已经是 network byte order（从 IP 头中读取），直接按字节序存储
 */
static void ip_reassembly_key_build(uint8_t *key, uint8_t *src_ip, uint8_t *dst_ip, uint16_t id) {
    memcpy(key, src_ip, NET_IP_LEN);
    memcpy(key + NET_IP_LEN, dst_ip, NET_IP_LEN);
    // id 已经是 network byte order，直接按字节存储（保持一致性）
    memcpy(key + NET_IP_LEN * 2, &id, sizeof(uint16_t));
}

/**
 * @brief 处理IP分片重组
 * 
 * @param buf 接收到的分片数据包
 * @param hdr IP头指针
 * @return int 1表示重组完成，0表示等待更多分片，-1表示错误
 */
static int ip_handle_fragment_reassembly(buf_t *buf, ip_hdr_t *hdr) {
    // 提取分片信息
    uint16_t flags_fragment = swap16(hdr->flags_fragment16);
    uint32_t fragment_offset = (flags_fragment & 0x1FFF) * 8; // 以字节为单位的数据偏移
    int more_fragments = (flags_fragment & IP_MORE_FRAGMENT) != 0;
    uint16_t id = swap16(hdr->id16);
    uint16_t hdr_len = hdr->hdr_len * 4;
    uint16_t data_len = swap16(hdr->total_len16) - hdr_len; // 当前分片的数据长度
    
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] Entered reassembly: id=%u, offset=%u, more_fragments=%d, data_len=%u\n",
           id, fragment_offset, more_fragments, data_len);
    #endif
    
    // 验证分片偏移必须是8字节对齐
    if (fragment_offset % 8 != 0) {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Invalid fragment offset: %u (not aligned to 8 bytes)\n", fragment_offset);
        #endif
        return -1; // 无效的分片偏移
    }
    
    // 构建重组键（注意：hdr->id16 是 network byte order，key 中保持 network byte order 以保持一致性）
    uint8_t reassembly_key[IP_REASSEMBLY_KEY_LEN];
    ip_reassembly_key_build(reassembly_key, hdr->src_ip, hdr->dst_ip, hdr->id16);
    
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] key: ");
    for (int i = 0; i < IP_REASSEMBLY_KEY_LEN; i++) {
        printf("%02x ", reassembly_key[i]);
    }
    printf("\n");
    #endif
    
    // 获取或创建重组条目
    ip_fragment_entry_t *entry = map_get(&ip_reassembly_map, reassembly_key);
    if (entry == NULL) {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] No entry found for id=%u, creating new entry\n", id);
        #endif
        // 检查重组缓冲区是否已满
        if (map_size(&ip_reassembly_map) >= MAX_REASSEMBLY_BUFS) {
            #ifdef DEBUG_IP_REASSEMBLY
            printf("[DEBUG] Reassembly table full\n");
            #endif
            return -1; // 重组表已满
        }
        
        // 创建新的重组条目（临时变量，用于初始化）
        ip_fragment_entry_t temp_entry;
        memcpy(temp_entry.src_ip, hdr->src_ip, NET_IP_LEN);
        memcpy(temp_entry.dst_ip, hdr->dst_ip, NET_IP_LEN);
        temp_entry.id = id;
        temp_entry.protocol = hdr->protocol;
        temp_entry.hdr_len = 0;
        temp_entry.has_first = 0;
        temp_entry.ip_header = NULL;
        temp_entry.reassembled_data = NULL;
        temp_entry.fragment_received = NULL;
        temp_entry.last_byte = 0;
        
        // 将 entry 复制到 map 内部
        if (map_set(&ip_reassembly_map, reassembly_key, &temp_entry) != 0) {
            // map_set 失败
            return -1;
        }
        
        // 重新获取 map 内部的 entry 指针
        entry = map_get(&ip_reassembly_map, reassembly_key);
        if (entry == NULL) {
            return -1;
        }
        
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] New entry created: id=%u\n", id);
        #endif
    } else {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Entry found: id=%u, last_byte=%u, has_first=%d\n",
               entry->id, entry->last_byte, entry->has_first);
        #endif
    }
    
    // 分配重组缓冲区（如果需要）
    if (entry->reassembled_data == NULL) {
        // 分配数据缓冲区（仅存储payload，不含IP头）
        entry->reassembled_data = malloc(BUF_MAX_LEN);
        entry->fragment_received = calloc(MAX_FRAGMENT_BLOCKS, sizeof(uint8_t));
        
        if (entry->reassembled_data == NULL || entry->fragment_received == NULL) {
            // 清理已分配的内存
            free(entry->reassembled_data);
            free(entry->fragment_received);
            map_delete(&ip_reassembly_map, reassembly_key);
            return -1;
        }
    }
    
    // 处理第一个分片（offset = 0）
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] Checking first fragment: fragment_offset=%u, entry->has_first=%d\n", 
           fragment_offset, entry->has_first);
    #endif
    if (fragment_offset == 0 && !entry->has_first) {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Processing first fragment: setting has_first=1\n");
        #endif
        entry->has_first = 1;
        entry->protocol = hdr->protocol;
        entry->hdr_len = hdr_len;
        
        // 单独保存第一个分片的IP头
        entry->ip_header = malloc(hdr_len);
        if (entry->ip_header == NULL) {
            // 分配失败，清理已分配的内存
            free(entry->reassembled_data);
            free(entry->fragment_received);
            map_delete(&ip_reassembly_map, reassembly_key);
            return -1;
        }
        memcpy(entry->ip_header, hdr, hdr_len);
        
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] After setting has_first: entry->has_first=%d\n", entry->has_first);
        #endif
    }
    
    // 验证数据长度和偏移范围（reassembled_data 只存储数据部分）
    if (fragment_offset + data_len > BUF_MAX_LEN) {
        // 数据超出范围，清理并返回错误
        // 先释放指针字段，再 map_delete
        free(entry->ip_header);
        free(entry->reassembled_data);
        free(entry->fragment_received);
        map_delete(&ip_reassembly_map, reassembly_key);
        return -1;
    }
    
    // 将当前分片的数据复制到重组缓冲区
    // 注意：所有数据都按数据区偏移量拼接，从 offset=0 开始，不包含IP头
    uint8_t *data_dst = entry->reassembled_data + fragment_offset;
    uint8_t *data_src = buf->data + hdr_len;
    memcpy(data_dst, data_src, data_len);
    
    // 标记已接收的8字节块
    uint32_t start_block = fragment_offset / 8;
    uint32_t end_block = (fragment_offset + data_len - 1) / 8;
    for (uint32_t i = start_block; i <= end_block && i < MAX_FRAGMENT_BLOCKS; i++) {
        entry->fragment_received[i] = 1;
    }
    
    // 更新最后一个字节的偏移（如果这是最后一个分片）
    if (!more_fragments) {
        entry->last_byte = fragment_offset + data_len;
    }
    
    // 检查是否重组完成
    // 条件：1) 已收到第一个分片 2) 已收到最后一个分片 3) 所有8字节块都已接收
    if (entry->has_first && entry->last_byte > 0) {
        // 检查所有需要的8字节块是否都已接收
        // last_byte 是最后一个字节的偏移量（不包含），所以需要的块数是 (last_byte + 7) / 8
        // 例如：last_byte=1000，需要块 0-124（共125个块），因为 (1000+7)/8 = 125.875，向上取整是126
        // 但实际上最后一个字节在块124（字节992-999），所以需要检查块0-124
        uint32_t required_blocks = (entry->last_byte + 7) / 8; // 向上取整
        int all_received = 1;
        
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Checking completeness: last_byte=%u, required_blocks=%u\n", 
               entry->last_byte, required_blocks);
        #endif
        
        // 检查从块0到最后一个包含数据的块
        for (uint32_t i = 0; i < required_blocks && i < MAX_FRAGMENT_BLOCKS; i++) {
            if (entry->fragment_received[i] == 0) {
                all_received = 0;
                #ifdef DEBUG_IP_REASSEMBLY
                printf("[DEBUG] Missing block %u\n", i);
                #endif
                break;
            }
        }
        
        if (all_received) {
            #ifdef DEBUG_IP_REASSEMBLY
            printf("[DEBUG] All fragments received, reassembly complete!\n");
            #endif
            // 重组完成，计算总长度
            uint32_t total_len = entry->hdr_len + entry->last_byte;
            
            if (total_len <= BUF_MAX_LEN) {
                // 使用 buf_init 初始化缓冲区
                if (buf_init(buf, total_len) != 0) {
                    // 初始化失败，清理并返回错误
                    // 先释放指针字段，再 map_delete
                    free(entry->ip_header);
                    free(entry->reassembled_data);
                    free(entry->fragment_received);
                    map_delete(&ip_reassembly_map, reassembly_key);
                    return -1;
                }
                
                // 拼接完整IP包：先复制IP头，再复制数据部分
                memcpy(buf->data, entry->ip_header, entry->hdr_len);
                memcpy(buf->data + entry->hdr_len, entry->reassembled_data, entry->last_byte);
                buf->len = total_len;
                
                // 更新IP头中的总长度字段（重组后的完整包长度）
                ip_hdr_t *reassembled_hdr = (ip_hdr_t *)buf->data;
                reassembled_hdr->total_len16 = swap16(total_len);
                // 清除分片标志和偏移
                reassembled_hdr->flags_fragment16 = 0;
                // 重新计算校验和
                reassembled_hdr->hdr_checksum16 = 0;
                reassembled_hdr->hdr_checksum16 = checksum16((uint16_t *)reassembled_hdr, entry->hdr_len);
                
                // 清理重组条目：先释放指针字段，再 map_delete
                // 注意：不要 free(entry)，因为 entry 是 map 内部的存储
                free(entry->ip_header);
                free(entry->reassembled_data);
                free(entry->fragment_received);
                map_delete(&ip_reassembly_map, reassembly_key);
                
                return 1; // 重组完成
            } else {
                // 包太大，清理并返回错误
                // 先释放指针字段，再 map_delete
                free(entry->ip_header);
                free(entry->reassembled_data);
                free(entry->fragment_received);
                map_delete(&ip_reassembly_map, reassembly_key);
                return -1;
            }
        }
    }
    
    return 0; // 重组未完成，等待更多分片
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] ip_in called: buf->len=%zu\n", buf->len);
    #endif
    
    // Step1: 检查数据包长度
    if (buf->len < sizeof(ip_hdr_t)) {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Packet too short, dropping\n");
        #endif
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_IP);
#endif
        return;
    }
    
    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;
    
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] IP packet: version=%d, hdr_len=%d, total_len=%d, id=%d\n",
           hdr->version, hdr->hdr_len, swap16(hdr->total_len16), swap16(hdr->id16));
    #endif
    
    // Step2: 报头检测
    if (hdr->version != IP_VERSION_4 || 
        hdr->hdr_len < 5 || 
        swap16(hdr->total_len16) > buf->len) {
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_IP);
#endif
        return;
    }
    
    // Step3: 校验头部校验和
    uint16_t saved_checksum = hdr->hdr_checksum16;
    hdr->hdr_checksum16 = 0;
    uint16_t computed_checksum = checksum16((uint16_t *)hdr, hdr->hdr_len * 4);
    
    if (saved_checksum != computed_checksum) {
        hdr->hdr_checksum16 = saved_checksum; // 恢复原值
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_IP);
#endif
        return;
    }
    hdr->hdr_checksum16 = saved_checksum; // 恢复原值
    
    // Step4: 对比目的IP地址
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] dst_ip=%d.%d.%d.%d, net_if_ip=%d.%d.%d.%d\n",
           hdr->dst_ip[0], hdr->dst_ip[1], hdr->dst_ip[2], hdr->dst_ip[3],
           net_if_ip[0], net_if_ip[1], net_if_ip[2], net_if_ip[3]);
    #endif
    if (memcmp(hdr->dst_ip, net_if_ip, NET_IP_LEN) != 0) {
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] IP address mismatch, dropping packet\n");
        #endif
#ifdef STATS_ENABLE
        stats_inc_dropped(STATS_PROTO_IP);
#endif
        return;
    }
    
    // 检查是否是分片包
    uint16_t flags_fragment = swap16(hdr->flags_fragment16);
    uint16_t fragment_offset = (flags_fragment & 0x1FFF) * 8;
    int more_fragments = (flags_fragment & IP_MORE_FRAGMENT) != 0;
    
    int is_fragment = (fragment_offset != 0) || more_fragments;
    
    #ifdef DEBUG_IP_REASSEMBLY
    printf("[DEBUG] Fragment check: offset=%u, more_fragments=%d, is_fragment=%d\n",
           fragment_offset, more_fragments, is_fragment);
    #endif
    
    if (is_fragment) {
        // 处理分片重组
        int reassembled = ip_handle_fragment_reassembly(buf, hdr);
        #ifdef DEBUG_IP_REASSEMBLY
        printf("[DEBUG] Reassembly result: %d\n", reassembled);
        #endif
        if (reassembled > 0) {
            // 重组完成，继续处理重组后的包
            // 重新解析IP头（因为重组后的数据已经在buf中了）
            hdr = (ip_hdr_t *)buf->data;
        } else {
            // 重组未完成，等待更多分片
            #ifdef DEBUG_IP_REASSEMBLY
            printf("[DEBUG] Reassembly not complete, waiting for more fragments\n");
            #endif
            return;
        }
    }
    
    // Step5: 去除填充字段
    uint16_t total_len = swap16(hdr->total_len16);
    if (buf->len > total_len) {
        buf_remove_padding(buf, buf->len - total_len);
    }
    
    // Step6: 去掉IP报头
    buf_remove_header(buf, hdr->hdr_len * 4);
    
    // Step7: 向上层传递数据包
    if (net_in(buf, hdr->protocol, hdr->src_ip) == -1) {
        // 重新添加IP头部用于发送ICMP错误报文
        buf_add_header(buf, hdr->hdr_len * 4);
        icmp_unreachable(buf, hdr->src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}
/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
// src/ip.c
void ip_fragment_out(buf_t *buf, uint8_t *dest_ip, net_protocol_t protocol, 
    int id, uint16_t offset, int mf) {
// Step1: 增加头部缓存空间
buf_add_header(buf, sizeof(ip_hdr_t));

// Step2: 填写头部字段
ip_hdr_t *hdr = (ip_hdr_t *)buf->data;

hdr->version = IP_VERSION_4;
hdr->hdr_len = sizeof(ip_hdr_t) / 4; // 以4字节为单位
hdr->tos = 0;
hdr->total_len16 = swap16(buf->len);
hdr->id16 = swap16(id);

// 设置标志和片偏移
uint16_t fragment_offset = (offset / 8) & 0x1FFF; // 片偏移以8字节为单位
if (mf) {
fragment_offset |= IP_MORE_FRAGMENT;
}
hdr->flags_fragment16 = swap16(fragment_offset);

hdr->ttl = IP_DEFALUT_TTL;
hdr->protocol = protocol;
hdr->hdr_checksum16 = 0;
memcpy(hdr->src_ip, net_if_ip, NET_IP_LEN);
memcpy(hdr->dst_ip, dest_ip, NET_IP_LEN);

// Step3: 计算并填写校验和
hdr->hdr_checksum16 = checksum16((uint16_t *)hdr, sizeof(ip_hdr_t));

// Step4: 发送数据
arp_out(buf, dest_ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
// src/ip.c
void ip_out(buf_t *buf, uint8_t *dest_ip, net_protocol_t protocol) {
    static uint16_t identification = 0;
    
    // Step1: 检查数据报包长
    size_t max_payload = NET_MTU - sizeof(ip_hdr_t);
    
    // Step2: 分片处理
    if (buf->len > max_payload) {
        size_t offset = 0;
        size_t remaining = buf->len;
        
        while (remaining > 0) {
            size_t fragment_size = (remaining > max_payload) ? max_payload : remaining;
            int mf = (remaining > fragment_size) ? 1 : 0; // 更多分片标志
            
            // 初始化分片缓冲区
            buf_t ip_buf;
            buf_init(&ip_buf, fragment_size);
            memcpy(ip_buf.data, buf->data + offset, fragment_size);
            
            // 发送分片
            ip_fragment_out(&ip_buf, dest_ip, protocol, identification, offset, mf);
            
            offset += fragment_size;
            remaining -= fragment_size;
        }
        identification++;
    } 
    // Step3: 直接发送
    else {
        ip_fragment_out(buf, dest_ip, protocol, identification, 0, 0);
        identification++;
    }
}

/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    // 初始化IP重组map
    map_init(&ip_reassembly_map, IP_REASSEMBLY_KEY_LEN, 
             sizeof(ip_fragment_entry_t), MAX_REASSEMBLY_BUFS, 
             IP_REASSEMBLY_TIMEOUT, 
             ip_reassembly_key_compare, ip_fragment_entry_constructor);
    
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}