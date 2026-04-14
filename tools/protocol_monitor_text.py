#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Protocol Stack Real-time Text Monitor
A simple text-based real-time monitoring tool similar to top/htop
"""

import json
import os
import sys
import time
import argparse
import glob
from datetime import datetime
from collections import deque

def find_latest_stats_file(directory='.'):
    """Find the latest protocol_stats_*.json file"""
    pattern = os.path.join(directory, 'protocol_stats_*.json')
    files = glob.glob(pattern)
    if not files:
        # Fallback to default filename
        default_file = os.path.join(directory, 'protocol_stats.json')
        if os.path.exists(default_file):
            return default_file
        return None
    # Return the most recently modified file
    return max(files, key=os.path.getmtime)

class TextMonitor:
    def __init__(self, stats_file=None, update_interval=0.5, auto_detect=True):
        self.stats_file = stats_file
        self.update_interval = update_interval
        self.auto_detect = auto_detect
        self.running = True
        self.last_data = None
        self.current_file = None
        self.history = {
            'rx_packets': deque(maxlen=50),
            'tx_packets': deque(maxlen=50),
            'rx_bytes': deque(maxlen=50),
            'tx_bytes': deque(maxlen=50),
            'errors': deque(maxlen=50),
            'dropped': deque(maxlen=50),
            'tcp_active': deque(maxlen=50),
            'timestamps': deque(maxlen=50)
        }
        
    def load_stats(self):
        """Load statistics from JSON file"""
        # Auto-detect latest file if enabled
        if self.auto_detect and self.stats_file is None:
            # Try to find latest file in current directory and parent build directory
            latest_file = find_latest_stats_file('.')
            if latest_file is None:
                latest_file = find_latest_stats_file('../build')
            if latest_file is None:
                latest_file = find_latest_stats_file('..')
            if latest_file:
                self.current_file = latest_file
            else:
                return None
        elif self.stats_file:
            self.current_file = self.stats_file
        else:
            return None
        
        if not os.path.exists(self.current_file):
            return None
        try:
            with open(self.current_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return None
    
    def format_bytes(self, bytes_val):
        """Format bytes to human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if bytes_val < 1024.0:
                return f"{bytes_val:.2f} {unit}"
            bytes_val /= 1024.0
        return f"{bytes_val:.2f} TB"
    
    def format_number(self, num):
        """Format large numbers with commas"""
        return f"{num:,}"
    
    def calculate_rate(self, values):
        """Calculate rate of change"""
        if len(values) < 2:
            return 0
        return values[-1] - values[-2]
    
    def clear_screen(self):
        """Clear screen (cross-platform)"""
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def print_header(self):
        """Print header"""
        print("=" * 80)
        print("Protocol Stack Real-time Monitor".center(80))
        print("=" * 80)
        if self.current_file:
            print(f"Stats File: {self.current_file}")
        elif self.stats_file:
            print(f"Stats File: {self.stats_file}")
        else:
            print("Stats File: (auto-detecting...)")
        print(f"Update Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 80)
        print()
    
    def print_total_stats(self, data):
        """Print total statistics"""
        total = data.get('total', {})
        rx_packets = total.get('rx_packets', 0)
        tx_packets = total.get('tx_packets', 0)
        rx_bytes = total.get('rx_bytes', 0)
        tx_bytes = total.get('tx_bytes', 0)
        
        # Add to history
        self.history['rx_packets'].append(rx_packets)
        self.history['tx_packets'].append(tx_packets)
        self.history['rx_bytes'].append(rx_bytes)
        self.history['tx_bytes'].append(tx_bytes)
        self.history['timestamps'].append(time.time())
        
        # Calculate rates
        rx_rate = self.calculate_rate(self.history['rx_packets'])
        tx_rate = self.calculate_rate(self.history['tx_packets'])
        rx_bytes_rate = self.calculate_rate(self.history['rx_bytes'])
        tx_bytes_rate = self.calculate_rate(self.history['tx_bytes'])
        
        print("TOTAL STATISTICS")
        print("-" * 80)
        print(f"{'Metric':<20} {'Total':<20} {'Rate':<20} {'Bytes':<20}")
        print("-" * 80)
        print(f"{'RX Packets':<20} {self.format_number(rx_packets):<20} "
              f"{self.format_number(rx_rate):<20} {self.format_bytes(rx_bytes):<20}")
        print(f"{'TX Packets':<20} {self.format_number(tx_packets):<20} "
              f"{self.format_number(tx_rate):<20} {self.format_bytes(tx_bytes):<20}")
        print()
    
    def print_protocol_stats(self, data):
        """Print protocol statistics"""
        protocols = data.get('protocols', [])
        proto_names = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
        
        print("PROTOCOL STATISTICS")
        print("-" * 80)
        print(f"{'Protocol':<12} {'RX Packets':<15} {'TX Packets':<15} "
              f"{'RX Bytes':<15} {'TX Bytes':<15} {'Errors':<10} {'Dropped':<10}")
        print("-" * 80)
        
        total_errors = 0
        total_dropped = 0
        
        for i, proto_data in enumerate(protocols):
            if i < len(proto_names):
                name = proto_names[i]
                rx_packets = proto_data.get('rx_packets', 0)
                tx_packets = proto_data.get('tx_packets', 0)
                rx_bytes = proto_data.get('rx_bytes', 0)
                tx_bytes = proto_data.get('tx_bytes', 0)
                rx_errors = proto_data.get('rx_errors', 0)
                tx_errors = proto_data.get('tx_errors', 0)
                dropped = proto_data.get('dropped', 0)
                errors = rx_errors + tx_errors
                
                total_errors += errors
                total_dropped += dropped
                
                print(f"{name:<12} {self.format_number(rx_packets):<15} "
                      f"{self.format_number(tx_packets):<15} "
                      f"{self.format_bytes(rx_bytes):<15} "
                      f"{self.format_bytes(tx_bytes):<15} "
                      f"{self.format_number(errors):<10} "
                      f"{self.format_number(dropped):<10}")
        
        self.history['errors'].append(total_errors)
        self.history['dropped'].append(total_dropped)
        print()
    
    def print_tcp_stats(self, data):
        """Print TCP connection statistics"""
        tcp_conn = data.get('tcp_connections', {})
        active = tcp_conn.get('active', 0)
        total = tcp_conn.get('total', 0)
        closed = tcp_conn.get('closed', 0)
        states = tcp_conn.get('states', {})
        
        self.history['tcp_active'].append(active)
        
        print("TCP CONNECTION STATISTICS")
        print("-" * 80)
        print(f"{'Active Connections':<30} {active}")
        print(f"{'Total Connections':<30} {total}")
        print(f"{'Closed Connections':<30} {closed}")
        print()
        print("TCP Connection States:")
        print(f"  {'LISTEN':<20} {states.get('listen', 0)}")
        print(f"  {'SYN_RECEIVED':<20} {states.get('syn_received', 0)}")
        print(f"  {'ESTABLISHED':<20} {states.get('established', 0)}")
        print(f"  {'LAST_ACK':<20} {states.get('last_ack', 0)}")
        print()
    
    def print_error_stats(self):
        """Print error statistics"""
        if len(self.history['errors']) < 2:
            return
        
        error_rate = self.calculate_rate(self.history['errors'])
        dropped_rate = self.calculate_rate(self.history['dropped'])
        
        current_errors = self.history['errors'][-1] if len(self.history['errors']) > 0 else 0
        current_dropped = self.history['dropped'][-1] if len(self.history['dropped']) > 0 else 0
        
        print("ERROR STATISTICS")
        print("-" * 80)
        print(f"{'Metric':<20} {'Total':<20} {'Rate':<20}")
        print("-" * 80)
        print(f"{'Total Errors':<20} {self.format_number(current_errors):<20} "
              f"{self.format_number(error_rate):<20}")
        print(f"{'Dropped Packets':<20} {self.format_number(current_dropped):<20} "
              f"{self.format_number(dropped_rate):<20}")
        print()
    
    def print_protocol_distribution(self, data):
        """Print protocol distribution"""
        protocols = data.get('protocols', [])
        proto_names = ['ARP', 'IP', 'ICMP', 'UDP', 'TCP']
        
        # Calculate totals
        proto_totals = {}
        grand_total = 0
        
        for i, proto_data in enumerate(protocols):
            if i < len(proto_names):
                name = proto_names[i]
                rx_packets = proto_data.get('rx_packets', 0)
                tx_packets = proto_data.get('tx_packets', 0)
                total = rx_packets + tx_packets
                proto_totals[name] = total
                grand_total += total
        
        if grand_total == 0:
            return
        
        print("PROTOCOL DISTRIBUTION")
        print("-" * 80)
        for name in proto_names:
            total = proto_totals.get(name, 0)
            percentage = (total / grand_total * 100) if grand_total > 0 else 0
            bar_length = int(percentage / 2)  # Scale to 50 chars max
            bar = '█' * bar_length
            print(f"{name:<12} {percentage:>6.2f}% {bar}")
        print()
    
    def print_footer(self):
        """Print footer with controls"""
        print("=" * 80)
        print("Press Ctrl+C to exit")
        print("=" * 80)
    
    def update_display(self, data):
        """Update and display all statistics"""
        if data is None:
            self.clear_screen()
            self.print_header()
            print("Waiting for statistics data...")
            if self.auto_detect:
                print("Auto-detecting latest protocol_stats_*.json file...")
                print("(Looking in current directory and ../build)")
            elif self.stats_file:
                print(f"Looking for file: {self.stats_file}")
            self.print_footer()
            return
        
        # Check if data changed
        if self.last_data == data:
            return  # Skip update if data unchanged
        
        self.last_data = data.copy() if isinstance(data, dict) else data
        
        self.clear_screen()
        self.print_header()
        self.print_total_stats(data)
        self.print_protocol_stats(data)
        self.print_tcp_stats(data)
        self.print_error_stats()
        self.print_protocol_distribution(data)
        self.print_footer()
    
    def run(self):
        """Main monitoring loop"""
        try:
            while self.running:
                data = self.load_stats()
                self.update_display(data)
                time.sleep(self.update_interval)
        except KeyboardInterrupt:
            self.clear_screen()
            print("\nMonitoring stopped.")
            sys.exit(0)

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Protocol Stack Real-time Text Monitor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python protocol_monitor_text.py
  python protocol_monitor_text.py -f ../build/protocol_stats_20240101_120000.json
  python protocol_monitor_text.py -f ../build/protocol_stats.json -i 1.0
  python protocol_monitor_text.py --no-auto-detect -f ../build/protocol_stats.json
        """
    )
    parser.add_argument('-f', '--file', default=None,
                       help='Path to statistics JSON file (default: auto-detect latest)')
    parser.add_argument('-i', '--interval', type=float, default=0.5,
                       help='Update interval in seconds (default: 0.5)')
    parser.add_argument('--no-auto-detect', action='store_true',
                       help='Disable auto-detection of latest stats file')
    
    args = parser.parse_args()
    
    monitor = TextMonitor(stats_file=args.file, 
                         update_interval=args.interval,
                         auto_detect=not args.no_auto_detect)
    monitor.run()

if __name__ == '__main__':
    main()

