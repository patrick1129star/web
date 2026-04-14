#include "icmp.h"

#include "ip.h"
#include "net.h"
#include "utils.h"
#ifdef STATS_ENABLE
#include "stats.h"
#endif
#include <string.h>

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    // Step1: 初始化并封装数据
    // 计算数据长度（ICMP报文总长度减去ICMP头部长度）
    size_t data_len = req_buf->len - sizeof(icmp_hdr_t);
    
    // 初始化txbuf
    buf_init(&txbuf, data_len);
    
    // 拷贝数据部分（从请求报文中，跳过ICMP头部）
    memcpy(txbuf.data, req_buf->data + sizeof(icmp_hdr_t), data_len);
    
    // 添加ICMP头部空间
    buf_add_header(&txbuf, sizeof(icmp_hdr_t));
    
    // 填写ICMP头部
    icmp_hdr_t *hdr = (icmp_hdr_t *)txbuf.data;
    icmp_hdr_t *req_hdr = (icmp_hdr_t *)req_buf->data;
    
    hdr->type = ICMP_TYPE_ECHO_REPLY;  // 回显应答
    hdr->code = 0;
    hdr->checksum16 = 0;  // 先填0，稍后计算
    hdr->id16 = req_hdr->id16;  // 拷贝标识符
    hdr->seq16 = req_hdr->seq16;  // 拷贝序列号
    
    // Step2: 填写校验和
    hdr->checksum16 = checksum16((uint16_t *)hdr, txbuf.len);
    
    // Step3: 发送数据报
#ifdef STATS_ENABLE
    stats_inc_tx(STATS_PROTO_ICMP, txbuf.len);
#endif
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    // Step1: 报头检测
    if (buf->len < sizeof(icmp_hdr_t)) {
#ifdef STATS_ENABLE
        stats_inc_rx_error(STATS_PROTO_ICMP);
#endif
        return;  // 数据包不完整，丢弃
    }
    
#ifdef STATS_ENABLE
    stats_inc_rx(STATS_PROTO_ICMP, buf->len);
#endif
    
    // Step2: 查看ICMP类型
    icmp_hdr_t *hdr = (icmp_hdr_t *)buf->data;
    
    // Step3: 回送回显应答
    if (hdr->type == ICMP_TYPE_ECHO_REQUEST) {
        icmp_resp(buf, src_ip);
    }
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    // Step1: 初始化并填写报头
    // recv_buf应该包含完整的IP数据包（IP首部+数据）
    // 需要包含IP首部（最多60字节）+ IP数据报的前8个字节
    ip_hdr_t *ip_hdr = (ip_hdr_t *)recv_buf->data;
    size_t ip_hdr_len = ip_hdr->hdr_len * 4;  // IP首部长度（以字节为单位）
    
    // 计算需要包含的数据长度：IP首部 + 前8字节数据
    size_t data_len = ip_hdr_len + 8;
    // 但recv_buf可能比这个长，我们只取需要的部分
    if (data_len > recv_buf->len) {
        data_len = recv_buf->len;  // 如果包太短，就取全部
    }
    
    // 初始化txbuf
    buf_init(&txbuf, data_len);
    
    // 拷贝IP首部和前8字节数据
    memcpy(txbuf.data, recv_buf->data, data_len);
    
    // 添加ICMP头部空间
    buf_add_header(&txbuf, sizeof(icmp_hdr_t));
    
    // 填写ICMP头部
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)txbuf.data;
    icmp_hdr->type = ICMP_TYPE_UNREACH;
    icmp_hdr->code = code;
    icmp_hdr->checksum16 = 0;  // 先填0，稍后计算
    icmp_hdr->id16 = 0;  // 差错报文中不使用
    icmp_hdr->seq16 = 0;  // 差错报文中不使用
    
    // Step2: 填写校验和
    icmp_hdr->checksum16 = checksum16((uint16_t *)icmp_hdr, txbuf.len);
    
    // Step3: 发送数据报
#ifdef STATS_ENABLE
    stats_inc_tx(STATS_PROTO_ICMP, txbuf.len);
#endif
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}