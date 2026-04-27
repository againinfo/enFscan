#!/usr/bin/env python3
"""
fscan 
-
"""

import csv
import matplotlib.pyplot as plt
import numpy as np
import sys
import os

# 
plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'SimHei', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

def read_csv(filepath):
    """ CSV """
    results = []
    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append({
                'threads': int(row['threads']),
                'duration_ms': float(row['duration_ms']),
                'pps': float(row['packets_per_sec']),
                'total': int(row['total_packets']),
                'success': int(row['tcp_success']),
                'failed': int(row['tcp_failed']),
                'success_rate': float(row['success_rate'])
            })
    return results

def create_charts(results, output_dir):
    """"""

    threads = [r['threads'] for r in results]
    pps = [r['pps'] for r in results]
    duration = [r['duration_ms']/1000 for r in results]  # 

    #  2x2 
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    fig.suptitle('fscan  (: 1.1.1.0/24)', fontsize=14, fontweight='bold')

    # 1:  vs 
    ax1 = axes[0, 0]
    ax1.plot(threads, pps, 'o-', color='#2ecc71', linewidth=2, markersize=8, label='')

    # 
    max_pps_idx = np.argmax(pps)
    ax1.axvline(x=threads[max_pps_idx], color='red', linestyle='--', alpha=0.7, label=f': {threads[max_pps_idx]}')
    ax1.scatter([threads[max_pps_idx]], [pps[max_pps_idx]], color='red', s=150, zorder=5, marker='*')

    ax1.set_xlabel('')
    ax1.set_ylabel(' (packets/s)')
    ax1.set_title(' vs ')
    ax1.legend()
    ax1.grid(True, alpha=0.3)

    # 2:  vs 
    ax2 = axes[0, 1]
    ax2.plot(threads, duration, 's-', color='#e74c3c', linewidth=2, markersize=8)

    ax2.set_xlabel('')
    ax2.set_ylabel(' ()')
    ax2.set_title(' vs ')
    ax2.grid(True, alpha=0.3)

    # 
    for t, d in zip(threads, duration):
        ax2.annotate(f'{d:.1f}s', (t, d), textcoords="offset points",
                    xytext=(0, 10), ha='center', fontsize=8)

    # 3:  (/)
    ax3 = axes[1, 0]
    efficiency = [p/t*100 for p, t in zip(pps, threads)]  # 100
    ax3.bar(range(len(threads)), efficiency, color='#3498db', alpha=0.7)
    ax3.set_xticks(range(len(threads)))
    ax3.set_xticklabels(threads)
    ax3.set_xlabel('')
    ax3.set_ylabel(' (pps/100)')
    ax3.set_title('')

    # 
    for i, e in enumerate(efficiency):
        ax3.text(i, e + 0.5, f'{e:.1f}', ha='center', fontsize=9)

    # 4: 
    ax4 = axes[1, 1]
    base_pps = pps[0]  # 200
    speedup = [p/base_pps for p in pps]
    ideal_speedup = [t/threads[0] for t in threads]  # 

    ax4.plot(threads, speedup, 'o-', color='#2ecc71', linewidth=2, markersize=8, label='')
    ax4.plot(threads, ideal_speedup, '--', color='#95a5a6', linewidth=1.5, label='')

    ax4.set_xlabel('')
    ax4.set_ylabel(' (200)')
    ax4.set_title('')
    ax4.legend()
    ax4.grid(True, alpha=0.3)

    plt.tight_layout()

    output_path = os.path.join(output_dir, 'internal_metrics_chart.png')
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    print(f": {output_path}")
    plt.close()

    # 
    fig2, ax = plt.subplots(figsize=(10, 6))

    # Y
    ax.set_xlabel('', fontsize=12)
    ax.set_ylabel(' (packets/s)', color='#2ecc71', fontsize=12)
    line1 = ax.plot(threads, pps, 'o-', color='#2ecc71', linewidth=2.5, markersize=10, label='')
    ax.tick_params(axis='y', labelcolor='#2ecc71')
    ax.axvline(x=threads[max_pps_idx], color='red', linestyle='--', alpha=0.5)
    ax.scatter([threads[max_pps_idx]], [pps[max_pps_idx]], color='red', s=200, zorder=5, marker='*')

    ax2 = ax.twinx()
    ax2.set_ylabel(' ()', color='#e74c3c', fontsize=12)
    line2 = ax2.plot(threads, duration, 's--', color='#e74c3c', linewidth=2, markersize=8, label='')
    ax2.tick_params(axis='y', labelcolor='#e74c3c')

    # 
    lines = line1 + line2
    labels = [l.get_label() for l in lines]
    ax.legend(lines, labels, loc='center right')

    ax.set_title('fscan :  vs \n(: 1.1.1.0/24, : 22,80,443,3389,8080)', fontsize=13)
    ax.grid(True, alpha=0.3)

    # 
    ax.annotate(f': {threads[max_pps_idx]}\n{pps[max_pps_idx]:.1f} pps',
                xy=(threads[max_pps_idx], pps[max_pps_idx]),
                xytext=(threads[max_pps_idx]+200, pps[max_pps_idx]-10),
                arrowprops=dict(arrowstyle='->', color='red'),
                fontsize=10, color='red')

    output_path2 = os.path.join(output_dir, 'scalability_chart.png')
    plt.savefig(output_path2, dpi=150, bbox_inches='tight')
    print(f": {output_path2}")
    plt.close()

def main():
    if len(sys.argv) < 2:
        input_file = "results/internal_metrics/precise_results.csv"
        output_dir = "results/internal_metrics"
    else:
        input_file = sys.argv[1]
        output_dir = os.path.dirname(input_file) or "."

    if not os.path.exists(input_file):
        print(f": {input_file}")
        sys.exit(1)

    print(f": {input_file}")
    results = read_csv(input_file)
    print(f" {len(results)} ")

    for r in results:
        print(f"  ={r['threads']}: {r['pps']:.1f} pps, ={r['duration_ms']/1000:.1f}s")

    create_charts(results, output_dir)

if __name__ == "__main__":
    main()
