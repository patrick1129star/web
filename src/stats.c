#include "stats.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#ifdef _WIN32
#include <io.h>
#define ftruncate(fd, len) _chsize(fd, len)
#else
#include <unistd.h>
#endif

static stats_t g_stats = {0};
static char g_stats_filename[256] = {0};

// 协议名称映射
static const char *proto_names[] = {
    "ARP",
    "IP",
    "ICMP",
    "UDP",
    "TCP"
};

void stats_init(void) {
    memset(&g_stats, 0, sizeof(stats_t));
    g_stats.last_update = time(NULL);
    
    // 使用固定文件名，所有数据追加到同一个文件
    if (g_stats_filename[0] == '\0') {
        strncpy(g_stats_filename, "protocol_stats.json", sizeof(g_stats_filename) - 1);
        g_stats_filename[sizeof(g_stats_filename) - 1] = '\0';
    }
}

void stats_inc_rx(stats_proto_t proto, size_t bytes) {
    if (proto < STATS_PROTO_COUNT) {
        g_stats.protocols[proto].rx_packets++;
        g_stats.protocols[proto].rx_bytes += bytes;
        g_stats.total_rx_packets++;
        g_stats.total_rx_bytes += bytes;
        g_stats.last_update = time(NULL);
    }
}

void stats_inc_tx(stats_proto_t proto, size_t bytes) {
    if (proto < STATS_PROTO_COUNT) {
        g_stats.protocols[proto].tx_packets++;
        g_stats.protocols[proto].tx_bytes += bytes;
        g_stats.total_tx_packets++;
        g_stats.total_tx_bytes += bytes;
        g_stats.last_update = time(NULL);
    }
}

void stats_inc_rx_error(stats_proto_t proto) {
    if (proto < STATS_PROTO_COUNT) {
        g_stats.protocols[proto].rx_errors++;
        g_stats.last_update = time(NULL);
    }
}

void stats_inc_tx_error(stats_proto_t proto) {
    if (proto < STATS_PROTO_COUNT) {
        g_stats.protocols[proto].tx_errors++;
        g_stats.last_update = time(NULL);
    }
}

void stats_inc_dropped(stats_proto_t proto) {
    if (proto < STATS_PROTO_COUNT) {
        g_stats.protocols[proto].dropped++;
        g_stats.last_update = time(NULL);
    }
}

void stats_tcp_conn_created(void) {
    g_stats.tcp_conn.total_connections++;
    g_stats.tcp_conn.active_connections++;
    g_stats.last_update = time(NULL);
}

void stats_tcp_conn_closed(void) {
    if (g_stats.tcp_conn.active_connections > 0) {
        g_stats.tcp_conn.active_connections--;
    }
    g_stats.tcp_conn.closed_connections++;
    g_stats.last_update = time(NULL);
}

void stats_tcp_state_changed(uint32_t old_state, uint32_t new_state) {
    // 更新旧状态计数
    switch (old_state) {
        case 1: // TCP_STATE_LISTEN
            if (g_stats.tcp_conn.listen_state > 0)
                g_stats.tcp_conn.listen_state--;
            break;
        case 3: // TCP_STATE_SYN_RECEIVED
            if (g_stats.tcp_conn.syn_received_state > 0)
                g_stats.tcp_conn.syn_received_state--;
            break;
        case 4: // TCP_STATE_ESTABLISHED
            if (g_stats.tcp_conn.established_state > 0)
                g_stats.tcp_conn.established_state--;
            break;
        case 9: // TCP_STATE_LAST_ACK
            if (g_stats.tcp_conn.last_ack_state > 0)
                g_stats.tcp_conn.last_ack_state--;
            break;
    }
    
    // 更新新状态计数
    switch (new_state) {
        case 1: // TCP_STATE_LISTEN
            g_stats.tcp_conn.listen_state++;
            break;
        case 3: // TCP_STATE_SYN_RECEIVED
            g_stats.tcp_conn.syn_received_state++;
            break;
        case 4: // TCP_STATE_ESTABLISHED
            g_stats.tcp_conn.established_state++;
            break;
        case 9: // TCP_STATE_LAST_ACK
            g_stats.tcp_conn.last_ack_state++;
            break;
    }
    
    g_stats.last_update = time(NULL);
}

void stats_get(stats_t *out) {
    if (out) {
        memcpy(out, &g_stats, sizeof(stats_t));
    }
}

// 辅助函数：将JSON对象写入字符串缓冲区（紧凑格式，用于JSONL）
static void write_json_object_to_buffer(char *buffer, size_t buffer_size) {
    int offset = 0;
    
    // 使用紧凑格式（单行），适合JSONL格式
    offset += snprintf(buffer + offset, buffer_size - offset, "{\"timestamp\":%ld", (long)g_stats.last_update);
    offset += snprintf(buffer + offset, buffer_size - offset, ",\"total\":{\"rx_packets\":%llu,\"tx_packets\":%llu,\"rx_bytes\":%llu,\"tx_bytes\":%llu}", 
                       (unsigned long long)g_stats.total_rx_packets,
                       (unsigned long long)g_stats.total_tx_packets,
                       (unsigned long long)g_stats.total_rx_bytes,
                       (unsigned long long)g_stats.total_tx_bytes);
    offset += snprintf(buffer + offset, buffer_size - offset, ",\"protocols\":[");
    
    for (int i = 0; i < STATS_PROTO_COUNT; i++) {
        offset += snprintf(buffer + offset, buffer_size - offset, 
                          "{\"name\":\"%s\",\"rx_packets\":%llu,\"tx_packets\":%llu,\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_errors\":%llu,\"tx_errors\":%llu,\"dropped\":%llu}%s",
                          proto_names[i],
                          (unsigned long long)g_stats.protocols[i].rx_packets,
                          (unsigned long long)g_stats.protocols[i].tx_packets,
                          (unsigned long long)g_stats.protocols[i].rx_bytes,
                          (unsigned long long)g_stats.protocols[i].tx_bytes,
                          (unsigned long long)g_stats.protocols[i].rx_errors,
                          (unsigned long long)g_stats.protocols[i].tx_errors,
                          (unsigned long long)g_stats.protocols[i].dropped,
                          i < STATS_PROTO_COUNT - 1 ? "," : "");
    }
    
    offset += snprintf(buffer + offset, buffer_size - offset, "]");
    offset += snprintf(buffer + offset, buffer_size - offset, ",\"tcp_connections\":{\"active\":%u,\"total\":%llu,\"closed\":%llu,\"states\":{\"listen\":%u,\"syn_received\":%u,\"established\":%u,\"last_ack\":%u}}",
                       g_stats.tcp_conn.active_connections,
                       (unsigned long long)g_stats.tcp_conn.total_connections,
                       (unsigned long long)g_stats.tcp_conn.closed_connections,
                       g_stats.tcp_conn.listen_state,
                       g_stats.tcp_conn.syn_received_state,
                       g_stats.tcp_conn.established_state,
                       g_stats.tcp_conn.last_ack_state);
    offset += snprintf(buffer + offset, buffer_size - offset, "}");
}

void stats_export_json(const char *filename) {
    // 使用JSONL格式（JSON Lines）：每行一个完整的JSON对象
    // 这种方式最简单可靠，直接追加即可，无需复杂的文件操作
    
    // 生成新的JSON对象（紧凑格式）
    char json_buffer[8192];  // 足够大的缓冲区
    write_json_object_to_buffer(json_buffer, sizeof(json_buffer));
    
    // 以追加模式打开文件（如果文件不存在会自动创建）
    FILE *fp = fopen(filename, "a");
    if (!fp) {
        return;
    }
    
    // 直接写入JSON对象，后面跟换行符
    fprintf(fp, "%s\n", json_buffer);
    
    // 立即刷新到磁盘，确保数据不丢失
    fflush(fp);
    fclose(fp);
}

const char *stats_get_filename(void) {
    if (g_stats_filename[0] == '\0') {
        // 如果文件名未初始化，生成一个
        stats_init();
    }
    return g_stats_filename;
}

void stats_reset(void) {
    memset(&g_stats, 0, sizeof(stats_t));
    g_stats.last_update = time(NULL);
    // 重置时保持使用同一个文件名（不清空文件，继续追加）
    // 如果需要清空文件，可以手动删除或使用 stats_reset_and_clear() 函数
}

