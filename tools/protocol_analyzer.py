#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Protocol Stack Statistics Analyzer
Offline analysis tool for protocol stack statistics JSON files
"""

import json
import os
import sys
import glob
import argparse
from datetime import datetime
from collections import defaultdict

try:
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False
    print("Warning: matplotlib not installed. Text-only analysis available.")
    print("Install with: pip install matplotlib")

def load_json_file(filename):
    """Load JSON statistics file - supports JSONL format (one JSON object per line)"""
    try:
        data_list = []
        with open(filename, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:  # Skip empty lines
                    continue
                try:
                    obj = json.loads(line)
                    data_list.append(obj)
                except json.JSONDecodeError as e:
                    # If first line fails, try loading as standard JSON (backward compatibility)
                    if line_num == 1:
                        f.seek(0)
                        try:
                            data = json.load(f)
                            if isinstance(data, list):
                                return data
                            else:
                                return [data]
                        except:
                            pass
                    print(f"Warning: Failed to parse line {line_num} in {filename}: {e}")
                    continue
        
        return data_list if data_list else None
    except IOError as e:
        print(f"Error loading {filename}: {e}")
        return None

def find_stats_files(directory='.', pattern='protocol_stats_*.json'):
    """Find all statistics JSON files"""
    pattern_path = os.path.join(directory, pattern)
    files = glob.glob(pattern_path)
    # Also check for default filename
    default_file = os.path.join(directory, 'protocol_stats.json')
    if os.path.exists(default_file) and default_file not in files:
        files.append(default_file)
    
    # Also check common locations if current directory has no files
    if not files:
        # Check build directory
        build_dir = os.path.join('..', 'build')
        if os.path.exists(build_dir):
            build_pattern = os.path.join(build_dir, pattern)
            files.extend(glob.glob(build_pattern))
            build_default = os.path.join(build_dir, 'protocol_stats.json')
            if os.path.exists(build_default) and build_default not in files:
                files.append(build_default)
    
    return sorted(files)

def parse_timestamp_from_filename(filename):
    """Extract timestamp from filename like protocol_stats_20241201_143022.json"""
    basename = os.path.basename(filename)
    if 'protocol_stats_' in basename:
        try:
            # Extract date and time from filename
            parts = basename.replace('protocol_stats_', '').replace('.json', '').split('_')
            if len(parts) >= 2:
                date_str = parts[0]  # YYYYMMDD
                time_str = parts[1]  # HHMMSS
                return datetime.strptime(f"{date_str}_{time_str}", "%Y%m%d_%H%M%S")
        except:
            pass
    # Fallback to file modification time
    return datetime.fromtimestamp(os.path.getmtime(filename))

def normalize_timestamp(ts, filename):
    """Convert timestamp to datetime object - handles both int (Unix timestamp) and datetime"""
    if ts is None:
        return parse_timestamp_from_filename(filename)
    if isinstance(ts, datetime):
        return ts
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts)
    # Try to parse as string
    if isinstance(ts, str):
        try:
            return datetime.fromtimestamp(float(ts))
        except:
            pass
    return parse_timestamp_from_filename(filename)

def analyze_single_file(data, filename):
    """Analyze a single statistics file - data can be a list or single object"""
    if data is None:
        return None
    
    # 如果data是数组，处理每个元素；如果是单个对象，转换为数组处理
    if isinstance(data, list):
        # 数组格式：返回所有数据点的列表
        results = []
        for item in data:
            ts = item.get('timestamp')
            result = {
                'filename': filename,
                'timestamp': normalize_timestamp(ts, filename),
                'total': item.get('total', {}),
                'protocols': {},
                'tcp_connections': item.get('tcp_connections', {}),
            }
            # Extract protocol statistics
            protocols = item.get('protocols', [])
            proto_names = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
            for i, proto_data in enumerate(protocols):
                if i < len(proto_names):
                    result['protocols'][proto_names[i]] = proto_data
            results.append(result)
        return results
    else:
        # 单个对象格式（向后兼容）
        ts = data.get('timestamp')
        result = {
            'filename': filename,
            'timestamp': normalize_timestamp(ts, filename),
            'total': data.get('total', {}),
            'protocols': {},
            'tcp_connections': data.get('tcp_connections', {}),
        }
        # Extract protocol statistics
        protocols = data.get('protocols', [])
        proto_names = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
        for i, proto_data in enumerate(protocols):
            if i < len(proto_names):
                result['protocols'][proto_names[i]] = proto_data
        return [result]  # 转换为列表以保持一致性

def analyze_multiple_files(files):
    """Analyze multiple statistics files"""
    results = []
    for filename in files:
        data = load_json_file(filename)
        file_results = analyze_single_file(data, filename)
        if file_results:
            # file_results可能是列表（数组格式）或单个结果
            if isinstance(file_results, list):
                results.extend(file_results)
            else:
                results.append(file_results)
    return sorted(results, key=lambda x: x['timestamp'])

def print_text_analysis(results):
    """Print text-based analysis"""
    if not results:
        print("No statistics data found.")
        return
    
    print("=" * 80)
    print("Protocol Stack Statistics Analysis".center(80))
    print("=" * 80)
    print(f"Total files analyzed: {len(results)}")
    print()
    
    # Latest statistics
    latest = results[-1]
    print("LATEST STATISTICS")
    print("-" * 80)
    print(f"File: {os.path.basename(latest['filename'])}")
    print(f"Timestamp: {latest['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    total = latest['total']
    print("Total Statistics:")
    print(f"  RX Packets: {total.get('rx_packets', 0):,}")
    print(f"  TX Packets: {total.get('tx_packets', 0):,}")
    print(f"  RX Bytes: {total.get('rx_bytes', 0):,}")
    print(f"  TX Bytes: {total.get('tx_bytes', 0):,}")
    print()
    
    print("Protocol Statistics:")
    for proto_name, proto_data in latest['protocols'].items():
        rx = proto_data.get('rx_packets', 0)
        tx = proto_data.get('tx_packets', 0)
        errors = proto_data.get('rx_errors', 0) + proto_data.get('tx_errors', 0)
        dropped = proto_data.get('dropped', 0)
        print(f"  {proto_name}:")
        print(f"    RX: {rx:,} packets, TX: {tx:,} packets")
        print(f"    Errors: {errors:,}, Dropped: {dropped:,}")
    print()
    
    tcp_conn = latest['tcp_connections']
    print("TCP Connection Statistics:")
    print(f"  Active: {tcp_conn.get('active', 0)}")
    print(f"  Total: {tcp_conn.get('total', 0):,}")
    print(f"  Closed: {tcp_conn.get('closed', 0):,}")
    print()
    
    # Trend analysis (if multiple files)
    if len(results) > 1:
        print("TREND ANALYSIS")
        print("-" * 80)
        first = results[0]
        last = results[-1]
        
        # Ensure timestamps are datetime objects
        first_ts = first['timestamp'] if isinstance(first['timestamp'], datetime) else normalize_timestamp(first['timestamp'], first['filename'])
        last_ts = last['timestamp'] if isinstance(last['timestamp'], datetime) else normalize_timestamp(last['timestamp'], last['filename'])
        time_diff = (last_ts - first_ts).total_seconds()
        if time_diff > 0:
            rx_diff = last['total'].get('rx_packets', 0) - first['total'].get('rx_packets', 0)
            tx_diff = last['total'].get('tx_packets', 0) - first['total'].get('tx_packets', 0)
            
            rx_rate = rx_diff / time_diff if time_diff > 0 else 0
            tx_rate = tx_diff / time_diff if time_diff > 0 else 0
            
            print(f"Time span: {time_diff:.1f} seconds")
            print(f"RX packet rate: {rx_rate:.2f} packets/sec")
            print(f"TX packet rate: {tx_rate:.2f} packets/sec")
        print()

def plot_analysis(results, output_dir='.'):
    """Generate visualization plots"""
    if not HAS_MATPLOTLIB:
        print("matplotlib not available. Skipping plots.")
        return
    
    if not results:
        print("No data to plot.")
        return
    
    # Extract data for plotting - ensure all timestamps are datetime objects
    timestamps = []
    for r in results:
        ts = r['timestamp']
        if not isinstance(ts, datetime):
            ts = normalize_timestamp(ts, r['filename'])
        timestamps.append(ts)
    rx_packets = [r['total'].get('rx_packets', 0) for r in results]
    tx_packets = [r['total'].get('tx_packets', 0) for r in results]
    rx_bytes = [r['total'].get('rx_bytes', 0) for r in results]
    tx_bytes = [r['total'].get('tx_bytes', 0) for r in results]
    
    # Create figure with subplots
    fig = plt.figure(figsize=(16, 12))
    fig.suptitle('Protocol Stack Statistics Analysis', fontsize=16, fontweight='bold')
    
    # 1. Packet count over time
    ax1 = plt.subplot(2, 3, 1)
    ax1.plot(timestamps, rx_packets, label='RX', color='green', linewidth=2, marker='o', markersize=3)
    ax1.plot(timestamps, tx_packets, label='TX', color='blue', linewidth=2, marker='s', markersize=3)
    ax1.set_title('Packet Count Over Time')
    ax1.set_xlabel('Time')
    ax1.set_ylabel('Packet Count')
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    ax1.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
    plt.setp(ax1.xaxis.get_majorticklabels(), rotation=45, ha='right')
    
    # 2. Byte count over time
    ax2 = plt.subplot(2, 3, 2)
    ax2.plot(timestamps, rx_bytes, label='RX', color='green', linewidth=2, marker='o', markersize=3)
    ax2.plot(timestamps, tx_bytes, label='TX', color='blue', linewidth=2, marker='s', markersize=3)
    ax2.set_title('Byte Count Over Time')
    ax2.set_xlabel('Time')
    ax2.set_ylabel('Bytes')
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    ax2.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
    plt.setp(ax2.xaxis.get_majorticklabels(), rotation=45, ha='right')
    
    # 3. Protocol distribution (latest)
    ax3 = plt.subplot(2, 3, 3)
    latest = results[-1]
    proto_names = []
    proto_totals = []
    for proto_name, proto_data in latest['protocols'].items():
        rx = proto_data.get('rx_packets', 0)
        tx = proto_data.get('tx_packets', 0)
        total = rx + tx
        if total > 0:
            proto_names.append(proto_name)
            proto_totals.append(total)
    
    if proto_totals:
        colors = ['#ff9999', '#66b3ff', '#99ff99', '#ffcc99', '#ff99cc']
        ax3.pie(proto_totals, labels=proto_names, autopct='%1.1f%%', 
                colors=colors[:len(proto_totals)], startangle=90)
        ax3.set_title('Protocol Distribution (Latest)')
    
    # 4. Protocol RX/TX comparison (latest)
    ax4 = plt.subplot(2, 3, 4)
    protocols = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
    rx_values = []
    tx_values = []
    for proto in protocols:
        proto_data = latest['protocols'].get(proto, {})
        rx_values.append(proto_data.get('rx_packets', 0))
        tx_values.append(proto_data.get('tx_packets', 0))
    
    x = range(len(protocols))
    width = 0.35
    ax4.bar([i - width/2 for i in x], rx_values, width, label='RX', color='green', alpha=0.7)
    ax4.bar([i + width/2 for i in x], tx_values, width, label='TX', color='blue', alpha=0.7)
    ax4.set_title('Protocol RX/TX Comparison (Latest)')
    ax4.set_xlabel('Protocol')
    ax4.set_ylabel('Packet Count')
    ax4.set_xticks(x)
    ax4.set_xticklabels(protocols)
    ax4.legend()
    ax4.grid(True, alpha=0.3, axis='y')
    
    # 5. Error statistics over time
    ax5 = plt.subplot(2, 3, 5)
    errors = []
    dropped = []
    for r in results:
        total_errors = 0
        total_dropped = 0
        for proto_data in r['protocols'].values():
            total_errors += proto_data.get('rx_errors', 0) + proto_data.get('tx_errors', 0)
            total_dropped += proto_data.get('dropped', 0)
        errors.append(total_errors)
        dropped.append(total_dropped)
    
    if errors or dropped:
        ax5.plot(timestamps, errors, label='Errors', color='red', linewidth=2, marker='o', markersize=3)
        ax5.plot(timestamps, dropped, label='Dropped', color='orange', linewidth=2, marker='s', markersize=3)
        ax5.set_title('Error Statistics Over Time')
        ax5.set_xlabel('Time')
        ax5.set_ylabel('Count')
        ax5.legend()
        ax5.grid(True, alpha=0.3)
        ax5.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
        plt.setp(ax5.xaxis.get_majorticklabels(), rotation=45, ha='right')
    
    # 6. TCP connection statistics
    ax6 = plt.subplot(2, 3, 6)
    tcp_active = [r['tcp_connections'].get('active', 0) for r in results]
    tcp_established = [r['tcp_connections'].get('states', {}).get('established', 0) for r in results]
    
    if tcp_active or tcp_established:
        ax6.plot(timestamps, tcp_active, label='Active', color='green', linewidth=2, marker='o', markersize=3)
        ax6.plot(timestamps, tcp_established, label='Established', color='blue', linewidth=2, marker='s', markersize=3)
        ax6.set_title('TCP Connection Statistics')
        ax6.set_xlabel('Time')
        ax6.set_ylabel('Connection Count')
        ax6.legend()
        ax6.grid(True, alpha=0.3)
        ax6.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
        plt.setp(ax6.xaxis.get_majorticklabels(), rotation=45, ha='right')
    
    plt.tight_layout()
    
    # Save figure
    output_file = os.path.join(output_dir, 'protocol_analysis.png')
    plt.savefig(output_file, dpi=150, bbox_inches='tight')
    print(f"Analysis plot saved to: {output_file}")
    
    # Show plot
    plt.show()

def export_summary(results, output_file='analysis_summary.txt'):
    """Export text summary to file"""
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 80 + "\n")
        f.write("Protocol Stack Statistics Analysis Summary\n".center(80))
        f.write("=" * 80 + "\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Files analyzed: {len(results)}\n\n")
        
        if results:
            latest = results[-1]
            f.write("LATEST STATISTICS\n")
            f.write("-" * 80 + "\n")
            f.write(f"File: {os.path.basename(latest['filename'])}\n")
            ts = latest['timestamp']
            if not isinstance(ts, datetime):
                ts = normalize_timestamp(ts, latest['filename'])
            f.write(f"Timestamp: {ts.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            total = latest['total']
            f.write("Total Statistics:\n")
            f.write(f"  RX Packets: {total.get('rx_packets', 0):,}\n")
            f.write(f"  TX Packets: {total.get('tx_packets', 0):,}\n")
            f.write(f"  RX Bytes: {total.get('rx_bytes', 0):,}\n")
            f.write(f"  TX Bytes: {total.get('tx_bytes', 0):,}\n\n")
            
            f.write("Protocol Statistics:\n")
            for proto_name, proto_data in latest['protocols'].items():
                rx = proto_data.get('rx_packets', 0)
                tx = proto_data.get('tx_packets', 0)
                errors = proto_data.get('rx_errors', 0) + proto_data.get('tx_errors', 0)
                dropped = proto_data.get('dropped', 0)
                f.write(f"  {proto_name}:\n")
                f.write(f"    RX: {rx:,} packets, TX: {tx:,} packets\n")
                f.write(f"    Errors: {errors:,}, Dropped: {dropped:,}\n")
    
    print(f"Summary exported to: {output_file}")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Protocol Stack Statistics Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze all stats files in current directory
  python protocol_analyzer.py

  # Analyze specific file
  python protocol_analyzer.py -f protocol_stats_20241201_143022.json

  # Analyze files in build directory
  python protocol_analyzer.py -d ../build

  # Generate plots and export summary
  python protocol_analyzer.py --plot --export
        """
    )
    parser.add_argument('-f', '--file', default=None,
                       help='Specific JSON file to analyze')
    parser.add_argument('-d', '--directory', default=None,
                       help='Directory to search for JSON files (default: auto-detect)')
    parser.add_argument('--pattern', default='protocol_stats_*.json',
                       help='File pattern to match (default: protocol_stats_*.json)')
    parser.add_argument('--plot', action='store_true',
                       help='Generate visualization plots (requires matplotlib)')
    parser.add_argument('--export', action='store_true',
                       help='Export text summary to file')
    parser.add_argument('-o', '--output', default='.',
                       help='Output directory for plots and exports (default: current directory)')
    
    args = parser.parse_args()
    
    # Find files to analyze
    if args.file:
        files = [args.file] if os.path.exists(args.file) else []
    else:
        # Auto-detect directory if not specified
        search_dir = args.directory
        if search_dir is None:
            # Try current directory first, then build directory
            search_dir = '.'
            files = find_stats_files(search_dir, args.pattern)
            if not files:
                # Try build directory
                build_dir = os.path.join('..', 'build')
                if os.path.exists(build_dir):
                    files = find_stats_files(build_dir, args.pattern)
        else:
            files = find_stats_files(search_dir, args.pattern)
    
    if not files:
        print(f"No statistics files found in {args.directory}")
        print(f"Pattern: {args.pattern}")
        sys.exit(1)
    
    print(f"Found {len(files)} statistics file(s)")
    for f in files:
        print(f"  - {f}")
    print()
    
    # Analyze files
    results = analyze_multiple_files(files)
    
    if not results:
        print("No valid statistics data found.")
        sys.exit(1)
    
    # Print text analysis
    print_text_analysis(results)
    
    # Generate plots if requested
    if args.plot:
        plot_analysis(results, args.output)
    
    # Export summary if requested
    if args.export:
        summary_file = os.path.join(args.output, 'analysis_summary.txt')
        export_summary(results, summary_file)

if __name__ == '__main__':
    main()

