#!/usr/bin/env python3
"""
fscan 

:
    python plot_results.py perf_results.csv
    python plot_results.py perf_results.csv -o my_chart.png
"""

import sys
import argparse

def main():
    parser = argparse.ArgumentParser(description=' fscan ')
    parser.add_argument('csv_file', help='CSV ')
    parser.add_argument('-o', '--output', default='scalability.png', help='')
    parser.add_argument('--style', choices=['default', 'dark', 'minimal'], default='default')
    args = parser.parse_args()

    try:
        import pandas as pd
        import matplotlib.pyplot as plt
        import matplotlib.ticker as ticker
        import matplotlib as mpl
    except ImportError:
        print(": pip install pandas matplotlib")
        sys.exit(1)

    # 
    plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'SimHei', 'DejaVu Sans']
    plt.rcParams['axes.unicode_minus'] = False  # 

    # 
    df = pd.read_csv(args.csv_file)

    # 
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))

    # 
    if args.style == 'dark':
        plt.style.use('dark_background')
        color1, color2 = '#00ff88', '#ff6b6b'
    else:
        color1, color2 = '#2563eb', '#dc2626'

    # 1:  vs 
    ax1.plot(df['threads'], df['ports_per_sec'], 'o-',
             color=color1, linewidth=2.5, markersize=10, label='')

    # 
    if len(df) > 0:
        base_rate = df['ports_per_sec'].iloc[0]
        base_threads = df['threads'].iloc[0]
        ideal = [base_rate * (t / base_threads) for t in df['threads']]
        ax1.plot(df['threads'], ideal, '--', color='gray', alpha=0.5, label='')

    ax1.set_xlabel('', fontsize=12)
    ax1.set_ylabel(' (/)', fontsize=12)
    ax1.set_title('fscan ', fontsize=14, fontweight='bold')
    ax1.grid(True, alpha=0.3)
    ax1.legend(loc='upper left')

    # 
    max_idx = df['ports_per_sec'].idxmax()
    max_threads = df['threads'].iloc[max_idx]
    max_rate = df['ports_per_sec'].iloc[max_idx]
    ax1.annotate(f': {max_rate:.0f} /\n@ {max_threads} ',
                 xy=(max_threads, max_rate),
                 xytext=(max_threads - 200, max_rate * 0.75),
                 fontsize=10,
                 arrowprops=dict(arrowstyle='->', color='gray'))

    # 2:  vs 
    ax2.plot(df['threads'], df['duration_sec'], 's-',
             color=color2, linewidth=2.5, markersize=10)

    ax2.set_xlabel('', fontsize=12)
    ax2.set_ylabel(' ()', fontsize=12)
    ax2.set_title('', fontsize=14, fontweight='bold')
    ax2.grid(True, alpha=0.3)

    # 
    min_idx = df['duration_sec'].idxmin()
    min_threads = df['threads'].iloc[min_idx]
    min_duration = df['duration_sec'].iloc[min_idx]
    ax2.annotate(f': {min_duration:.2f} \n@ {min_threads} ',
                 xy=(min_threads, min_duration),
                 xytext=(min_threads - 200, min_duration * 1.5),
                 fontsize=10,
                 arrowprops=dict(arrowstyle='->', color='gray'))

    plt.tight_layout()
    plt.savefig(args.output, dpi=150, bbox_inches='tight')
    print(f": {args.output}")

    # 
    print("\n===  ===")
    print(f": {max_threads} (: {max_rate:.0f} ports/sec)")
    print(f": {min_duration:.2f}s @ {min_threads} ")

    # 
    if len(df) >= 2:
        efficiency = (df['ports_per_sec'].iloc[-1] / df['ports_per_sec'].iloc[0]) / \
                     (df['threads'].iloc[-1] / df['threads'].iloc[0]) * 100
        print(f": {efficiency:.1f}% ()")

        if efficiency < 50:
            print("⚠️  ")
        elif efficiency > 80:
            print("✅ ")


if __name__ == '__main__':
    main()
