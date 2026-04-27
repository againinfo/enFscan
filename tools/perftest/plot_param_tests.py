#!/usr/bin/env python3
"""
fscan 
"""

import csv
import matplotlib.pyplot as plt
import numpy as np
import os

# 
plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'SimHei', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

def read_csv(filepath):
    results = []
    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append(row)
    return results

def create_charts(output_dir):
    # 
    time_file = os.path.join(output_dir, "time_results.csv")
    mt_file = os.path.join(output_dir, "mt_results.csv")

    time_data = read_csv(time_file)
    mt_data = read_csv(mt_file)

    # 
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle('fscan  (: 1.1.1.0/24)', fontsize=14, fontweight='bold')

    # ==================== 1: -time  ====================
    ax1 = axes[0]

    times = [int(d['time_seconds']) for d in time_data]
    pps = [float(d['packets_per_sec']) for d in time_data]
    duration = [float(d['duration_ms'])/1000 for d in time_data]

    # Y
    color1 = '#2ecc71'
    ax1.set_xlabel(' -time ()', fontsize=11)
    ax1.set_ylabel(' (pps)', color=color1, fontsize=11)
    bars = ax1.bar([x - 0.2 for x in range(len(times))], pps, 0.4, color=color1, alpha=0.7, label='')
    ax1.tick_params(axis='y', labelcolor=color1)
    ax1.set_xticks(range(len(times)))
    ax1.set_xticklabels([f'{t}s' for t in times])

    # 
    max_idx = np.argmax(pps)
    ax1.bar(max_idx - 0.2, pps[max_idx], 0.4, color='#27ae60', alpha=0.9, edgecolor='red', linewidth=2)

    ax1_twin = ax1.twinx()
    color2 = '#e74c3c'
    ax1_twin.set_ylabel(' ()', color=color2, fontsize=11)
    ax1_twin.bar([x + 0.2 for x in range(len(times))], duration, 0.4, color=color2, alpha=0.7, label='')
    ax1_twin.tick_params(axis='y', labelcolor=color2)

    # 
    for i, (p, d) in enumerate(zip(pps, duration)):
        ax1.text(i - 0.2, p + 2, f'{p:.1f}', ha='center', fontsize=9, color=color1)
        ax1_twin.text(i + 0.2, d + 0.3, f'{d:.1f}s', ha='center', fontsize=9, color=color2)

    ax1.set_title('-time \n(: 3)', fontsize=12)
    ax1.axhline(y=pps[2], color='gray', linestyle='--', alpha=0.5, label='')

    # 
    default_pps = pps[2]  # time=3 
    improvement = [(p - default_pps) / default_pps * 100 for p in pps]

    # ==================== 2: -mt  ====================
    ax2 = axes[1]

    mts = [int(d['module_threads']) for d in mt_data]
    mt_pps = [float(d['packets_per_sec']) for d in mt_data]
    mt_duration = [float(d['duration_ms'])/1000 for d in mt_data]

    ax2.bar(range(len(mts)), mt_pps, color='#3498db', alpha=0.7)
    ax2.set_xlabel(' -mt', fontsize=11)
    ax2.set_ylabel(' (pps)', fontsize=11)
    ax2.set_xticks(range(len(mts)))
    ax2.set_xticklabels(mts)
    ax2.set_title('-mt \n(: 20, POC)', fontsize=12)

    # 
    for i, p in enumerate(mt_pps):
        ax2.text(i, p + 0.5, f'{p:.1f}', ha='center', fontsize=9)

    # 
    mt_range = max(mt_pps) - min(mt_pps)
    ax2.set_ylim(min(mt_pps) - 5, max(mt_pps) + 5)

    # 
    ax2.text(0.5, 0.95, f': {mt_range:.2f} pps ()',
             transform=ax2.transAxes, ha='center', fontsize=10,
             bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.5))

    plt.tight_layout()

    output_path = os.path.join(output_dir, 'param_test_chart.png')
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    print(f": {output_path}")
    plt.close()

    # ====================  ====================
    fig2, ax = plt.subplots(figsize=(10, 6))

    x = np.arange(len(times))
    width = 0.35

    # 
    colors = ['#e74c3c' if imp < 0 else '#2ecc71' for imp in improvement]
    bars = ax.bar(x, improvement, width, color=colors, alpha=0.8)

    ax.axhline(y=0, color='black', linestyle='-', linewidth=0.5)
    ax.set_xlabel(' -time ()', fontsize=12)
    ax.set_ylabel('(3) (%)', fontsize=12)
    ax.set_title('-time ', fontsize=14, fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels([f'{t}s' for t in times])

    # 
    for i, (bar, imp) in enumerate(zip(bars, improvement)):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height + (1 if height >= 0 else -3),
                f'{imp:+.1f}%', ha='center', va='bottom' if height >= 0 else 'top',
                fontsize=11, fontweight='bold')

    # 
    ax.text(0.02, 0.98,
            ':\n• : -time 1  2\n• : -time 3 ()\n• : -time 5+',
            transform=ax.transAxes, fontsize=10, verticalalignment='top',
            bbox=dict(boxstyle='round', facecolor='lightyellow', alpha=0.8))

    plt.tight_layout()

    output_path2 = os.path.join(output_dir, 'time_optimization_chart.png')
    plt.savefig(output_path2, dpi=150, bbox_inches='tight')
    print(f": {output_path2}")
    plt.close()

def main():
    output_dir = "results/param_tests"
    create_charts(output_dir)

if __name__ == "__main__":
    main()
