#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Protocol Stack Visualization Monitor
Real-time display of protocol stack running status and packet flow
"""

import json
import os
import sys
import time
import threading
import argparse
from datetime import datetime
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation
import matplotlib.patches as mpatches
from collections import deque
import tkinter as tk
from tkinter import ttk

# 全局数据存储
class ProtocolStats:
    def __init__(self, max_points=100):
        self.max_points = max_points
        self.timestamps = deque(maxlen=max_points)
        self.protocols = {
            'ARP': {'rx': deque(maxlen=max_points), 'tx': deque(maxlen=max_points)},
            'IP': {'rx': deque(maxlen=max_points), 'tx': deque(maxlen=max_points)},
            'ICMP': {'rx': deque(maxlen=max_points), 'tx': deque(maxlen=max_points)},
            'UDP': {'rx': deque(maxlen=max_points), 'tx': deque(maxlen=max_points)},
            'TCP': {'rx': deque(maxlen=max_points), 'tx': deque(maxlen=max_points)},
        }
        self.tcp_conn = {
            'active': deque(maxlen=max_points),
            'total': deque(maxlen=max_points),
            'established': deque(maxlen=max_points),
        }
        self.total_rx = deque(maxlen=max_points)
        self.total_tx = deque(maxlen=max_points)
        self.total_rx_bytes = deque(maxlen=max_points)
        self.total_tx_bytes = deque(maxlen=max_points)
        self.errors = {
            'rx_errors': deque(maxlen=max_points),
            'tx_errors': deque(maxlen=max_points),
            'dropped': deque(maxlen=max_points),
        }
        self.lock = threading.Lock()
        self.last_data = None  # Store last data for incremental calculation
        
    def update(self, data):
        """Update statistics data"""
        with self.lock:
            # Check if data has changed
            if self.last_data is not None and self.last_data == data:
                return  # Data unchanged, skip update
            
            timestamp = datetime.now()
            self.timestamps.append(timestamp)
            
            # Update protocol statistics
            for proto in self.protocols.keys():
                proto_idx = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP'].index(proto)
                if proto_idx < len(data.get('protocols', [])):
                    proto_data = data['protocols'][proto_idx]
                    self.protocols[proto]['rx'].append(proto_data.get('rx_packets', 0))
                    self.protocols[proto]['tx'].append(proto_data.get('tx_packets', 0))
            
            # Update TCP connection statistics
            tcp_conn_data = data.get('tcp_connections', {})
            self.tcp_conn['active'].append(tcp_conn_data.get('active', 0))
            self.tcp_conn['total'].append(tcp_conn_data.get('total', 0))
            self.tcp_conn['established'].append(tcp_conn_data.get('states', {}).get('established', 0))
            
            # Update totals
            total = data.get('total', {})
            self.total_rx.append(total.get('rx_packets', 0))
            self.total_tx.append(total.get('tx_packets', 0))
            self.total_rx_bytes.append(total.get('rx_bytes', 0))
            self.total_tx_bytes.append(total.get('tx_bytes', 0))
            
            # Update error statistics
            total_errors = 0
            total_dropped = 0
            for proto_data in data.get('protocols', []):
                total_errors += proto_data.get('rx_errors', 0) + proto_data.get('tx_errors', 0)
                total_dropped += proto_data.get('dropped', 0)
            self.errors['rx_errors'].append(total_errors)
            self.errors['dropped'].append(total_dropped)
            
            # Save current data
            self.last_data = data.copy() if isinstance(data, dict) else data

# Global statistics object
stats = ProtocolStats()

def load_stats(filename='protocol_stats.json'):
    """Load statistics data from JSON file"""
    if not os.path.exists(filename):
        return None
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return None

class ProtocolMonitor:
    def __init__(self, stats_file='protocol_stats.json'):
        self.fig = plt.figure(figsize=(16, 10))
        self.fig.suptitle('Protocol Stack Real-time Monitor', fontsize=16, fontweight='bold')
        self.setup_plots()
        self.stats_file = stats_file
        self.update_count = 0
        
    def setup_plots(self):
        """Setup all subplots"""
        # 1. Packet RX/TX count line chart
        self.ax1 = self.fig.add_subplot(2, 3, 1)
        self.ax1.set_title('Packet RX/TX Count', fontsize=12)
        self.ax1.set_xlabel('Time')
        self.ax1.set_ylabel('Packet Count')
        self.ax1.grid(True, alpha=0.3)
        self.line_rx, = self.ax1.plot([], [], label='RX', color='green', linewidth=2)
        self.line_tx, = self.ax1.plot([], [], label='TX', color='blue', linewidth=2)
        self.ax1.legend()
        
        # 2. Protocol packet distribution pie chart
        self.ax2 = self.fig.add_subplot(2, 3, 2)
        self.ax2.set_title('Protocol Packet Distribution', fontsize=12)
        
        # 3. TCP connection status
        self.ax3 = self.fig.add_subplot(2, 3, 3)
        self.ax3.set_title('TCP Connection Status', fontsize=12)
        self.ax3.set_xlabel('Time')
        self.ax3.set_ylabel('Connection Count')
        self.ax3.grid(True, alpha=0.3)
        self.line_active, = self.ax3.plot([], [], label='Active', color='green', linewidth=2)
        self.line_established, = self.ax3.plot([], [], label='Established', color='blue', linewidth=2)
        self.ax3.legend()
        
        # 4. Protocol RX/TX comparison bar chart
        self.ax4 = self.fig.add_subplot(2, 3, 4)
        self.ax4.set_title('Protocol RX/TX Comparison', fontsize=12)
        self.ax4.set_xlabel('Protocol')
        self.ax4.set_ylabel('Packet Count')
        self.ax4.grid(True, alpha=0.3, axis='y')
        
        # 5. Error statistics
        self.ax5 = self.fig.add_subplot(2, 3, 5)
        self.ax5.set_title('Error Statistics', fontsize=12)
        self.ax5.set_xlabel('Time')
        self.ax5.set_ylabel('Error Count')
        self.ax5.grid(True, alpha=0.3)
        self.line_errors, = self.ax5.plot([], [], label='Errors', color='red', linewidth=2)
        self.line_dropped, = self.ax5.plot([], [], label='Dropped', color='orange', linewidth=2)
        self.ax5.legend()
        
        # 6. Data traffic statistics
        self.ax6 = self.fig.add_subplot(2, 3, 6)
        self.ax6.set_title('Data Traffic (Bytes)', fontsize=12)
        self.ax6.set_xlabel('Time')
        self.ax6.set_ylabel('Bytes')
        self.ax6.grid(True, alpha=0.3)
        self.line_bytes_rx, = self.ax6.plot([], [], label='RX', color='green', linewidth=2)
        self.line_bytes_tx, = self.ax6.plot([], [], label='TX', color='blue', linewidth=2)
        self.ax6.legend()
        
        plt.tight_layout()
    
    def update_plot(self, frame):
        """Update all charts"""
        with stats.lock:
            if len(stats.timestamps) == 0:
                return
            
            # Update time axis (using relative time)
            times = [(t - stats.timestamps[0]).total_seconds() for t in stats.timestamps]
            
            # 1. Update packet RX/TX count line chart
            self.ax1.clear()
            self.ax1.set_title('Packet RX/TX Count', fontsize=12)
            self.ax1.set_xlabel('Time (seconds)')
            self.ax1.set_ylabel('Packet Count')
            self.ax1.grid(True, alpha=0.3)
            if len(times) > 0:
                self.ax1.plot(times, list(stats.total_rx), label='RX', color='green', linewidth=2)
                self.ax1.plot(times, list(stats.total_tx), label='TX', color='blue', linewidth=2)
            self.ax1.legend()
            
            # 2. Update protocol packet distribution pie chart
            self.ax2.clear()
            self.ax2.set_title('Protocol Packet Distribution', fontsize=12)
            if len(stats.protocols['IP']['rx']) > 0:
                protocol_names = []
                protocol_values = []
                for proto_name in ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']:
                    rx_val = stats.protocols[proto_name]['rx'][-1] if len(stats.protocols[proto_name]['rx']) > 0 else 0
                    tx_val = stats.protocols[proto_name]['tx'][-1] if len(stats.protocols[proto_name]['tx']) > 0 else 0
                    total = rx_val + tx_val
                    if total > 0:
                        protocol_names.append(proto_name)
                        protocol_values.append(total)
                
                if len(protocol_values) > 0:
                    colors = ['#ff9999', '#66b3ff', '#99ff99', '#ffcc99', '#ff99cc']
                    self.ax2.pie(protocol_values, labels=protocol_names, autopct='%1.1f%%', 
                                colors=colors[:len(protocol_values)], startangle=90)
            
            # 3. Update TCP connection status
            self.ax3.clear()
            self.ax3.set_title('TCP Connection Status', fontsize=12)
            self.ax3.set_xlabel('Time (seconds)')
            self.ax3.set_ylabel('Connection Count')
            self.ax3.grid(True, alpha=0.3)
            if len(times) > 0:
                self.ax3.plot(times, list(stats.tcp_conn['active']), label='Active', color='green', linewidth=2)
                self.ax3.plot(times, list(stats.tcp_conn['established']), label='Established', color='blue', linewidth=2)
            self.ax3.legend()
            
            # 4. Update protocol RX/TX comparison bar chart
            self.ax4.clear()
            self.ax4.set_title('Protocol RX/TX Comparison', fontsize=12)
            self.ax4.set_xlabel('Protocol')
            self.ax4.set_ylabel('Packet Count')
            self.ax4.grid(True, alpha=0.3, axis='y')
            if len(stats.protocols['IP']['rx']) > 0:
                protocols = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
                rx_values = []
                tx_values = []
                for proto in protocols:
                    rx_val = stats.protocols[proto]['rx'][-1] if len(stats.protocols[proto]['rx']) > 0 else 0
                    tx_val = stats.protocols[proto]['tx'][-1] if len(stats.protocols[proto]['tx']) > 0 else 0
                    rx_values.append(rx_val)
                    tx_values.append(tx_val)
                
                x = range(len(protocols))
                width = 0.35
                self.ax4.bar([i - width/2 for i in x], rx_values, width, label='RX', color='green', alpha=0.7)
                self.ax4.bar([i + width/2 for i in x], tx_values, width, label='TX', color='blue', alpha=0.7)
                self.ax4.set_xticks(x)
                self.ax4.set_xticklabels(protocols)
                self.ax4.legend()
            
            # 5. Update error statistics
            self.ax5.clear()
            self.ax5.set_title('Error Statistics', fontsize=12)
            self.ax5.set_xlabel('Time (seconds)')
            self.ax5.set_ylabel('Error Count')
            self.ax5.grid(True, alpha=0.3)
            if len(times) > 0:
                self.ax5.plot(times, list(stats.errors['rx_errors']), label='Errors', color='red', linewidth=2)
                self.ax5.plot(times, list(stats.errors['dropped']), label='Dropped', color='orange', linewidth=2)
            self.ax5.legend()
            
            # 6. Update data traffic statistics (using actual bytes from stats)
            self.ax6.clear()
            self.ax6.set_title('Data Traffic (Bytes)', fontsize=12)
            self.ax6.set_xlabel('Time (seconds)')
            self.ax6.set_ylabel('Bytes')
            self.ax6.grid(True, alpha=0.3)
            if len(times) > 0 and len(stats.total_rx_bytes) > 0:
                # Use actual bytes data from statistics
                self.ax6.plot(times, list(stats.total_rx_bytes), label='RX', color='green', linewidth=2)
                self.ax6.plot(times, list(stats.total_tx_bytes), label='TX', color='blue', linewidth=2)
            self.ax6.legend()
    
    def start_monitoring(self):
        """Start monitoring"""
        def update_data():
            """Background thread: periodically read statistics data"""
            while True:
                data = load_stats(self.stats_file)
                if data:
                    stats.update(data)
                time.sleep(0.5)  # Update every 0.5 seconds
        
        # Start background update thread
        update_thread = threading.Thread(target=update_data, daemon=True)
        update_thread.start()
        
        # Start animation
        ani = FuncAnimation(self.fig, self.update_plot, interval=500, blit=False)
        plt.show()

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Protocol Stack Visualization Monitor')
    parser.add_argument('-f', '--file', default='protocol_stats.json',
                       help='Path to statistics JSON file (default: protocol_stats.json)')
    args = parser.parse_args()
    
    print("Protocol Stack Visualization Monitor")
    print("=" * 50)
    print("Starting monitoring interface...")
    print("Please ensure the protocol stack program is running and generating", args.file)
    print("=" * 50)
    
    monitor = ProtocolMonitor(stats_file=args.file)
    monitor.start_monitoring()

if __name__ == '__main__':
    main()

