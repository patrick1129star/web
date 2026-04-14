# 协议栈可视化监控工具使用说明

## 功能概述

本工具提供协议栈的实时可视化监控，包括：

1. **数据包收发统计**：实时显示各协议的数据包收发数量
2. **协议占比分析**：以饼图展示不同协议的数据包占比
3. **TCP连接状态监控**：显示TCP连接的建立、活跃状态等
4. **错误统计**：监控协议栈的错误和丢包情况
5. **数据流量分析**：显示数据流量趋势

## 编译配置

### 1. 启用统计功能

在编译协议栈时，需要定义 `STATS_ENABLE` 宏来启用统计功能。

修改 `CMakeLists.txt`，在相应的 target 中添加：

```cmake
target_compile_definitions(web_server PUBLIC STATS_ENABLE ICMP TCP)
target_compile_definitions(tcp_server PUBLIC STATS_ENABLE ICMP TCP)
target_compile_definitions(udp_server PUBLIC STATS_ENABLE ICMP UDP)
```

或者在代码中直接定义：

```c
#define STATS_ENABLE
```

### 2. 编译统计模块

确保 `src/stats.c` 被包含在编译列表中。如果使用 CMake，`aux_source_directory` 应该会自动包含。

## 使用方法

### 1. 启动协议栈程序

启动你的协议栈程序（如 `web_server`、`tcp_server` 等）：

```bash
cd build
./web_server.exe  # Windows
# 或
./web_server     # Linux
```

程序会自动在每1000次轮询后生成 `protocol_stats.json` 文件。

### 2. 运行可视化工具

在另一个终端中运行 Python 监控工具：

```bash
cd tools
python protocol_monitor.py
```

或者：

```bash
python3 protocol_monitor.py
```

### 3. 查看监控界面

工具会打开一个包含6个子图的监控界面：

- **数据包收发数量**：折线图显示总收发包数趋势
- **协议数据包占比**：饼图显示各协议占比
- **TCP连接状态**：折线图显示TCP连接数变化
- **各协议收发对比**：柱状图对比各协议的收发情况
- **错误统计**：折线图显示错误和丢包趋势
- **数据流量**：折线图显示数据流量趋势

## 依赖库

Python 监控工具需要以下库：

```bash
pip install matplotlib
```

或者：

```bash
pip3 install matplotlib
```

## 配置说明

### 修改统计导出频率

在 `src/net.c` 的 `net_poll()` 函数中，可以修改导出频率：

```c
if (poll_count % 1000 == 0) {  // 改为其他数值，如 500、2000 等
    stats_export_json("protocol_stats.json");
}
```

### 修改监控更新频率

在 `tools/protocol_monitor.py` 中：

```python
time.sleep(0.5)  # 修改为其他值，如 0.1、1.0 等
```

### 修改图表数据点数量

在 `tools/protocol_monitor.py` 中：

```python
stats = ProtocolStats(max_points=100)  # 修改为其他值
```

## 文件说明

- `include/stats.h`：统计模块头文件
- `src/stats.c`：统计模块实现
- `tools/protocol_monitor.py`：Python可视化工具
- `protocol_stats.json`：统计数据JSON文件（运行时自动生成）

## 注意事项

1. 确保协议栈程序有写入 `protocol_stats.json` 的权限
2. 如果JSON文件格式错误，监控工具会跳过该次更新
3. 监控工具会持续读取JSON文件，即使协议栈程序重启也能继续监控
4. 建议在性能测试时适当降低导出频率，避免影响协议栈性能

## 故障排除

### 问题1：监控界面没有数据显示

- 检查 `protocol_stats.json` 文件是否存在
- 检查文件格式是否正确（JSON格式）
- 确认协议栈程序正在运行并生成统计数据

### 问题2：编译错误

- 确认 `STATS_ENABLE` 宏已定义
- 确认 `src/stats.c` 被包含在编译列表中
- 检查所有必要的头文件是否包含

### 问题3：Python工具无法运行

- 确认已安装 matplotlib：`pip install matplotlib`
- 检查Python版本（建议Python 3.6+）
- 查看错误信息并解决依赖问题

