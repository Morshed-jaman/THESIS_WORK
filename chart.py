import matplotlib.pyplot as plt

# Data for the chart
payloads = [250, 512, 1024, 2048]
hybrid_overhead_pct = [36.80, 17.97, 8.98, 4.49]
aes_overhead_pct = [11.20, 5.47, 2.73, 1.37]

# Create the figure
plt.figure(figsize=(9, 6))

# Plot the lines
plt.plot(payloads, hybrid_overhead_pct, marker='o', linestyle='-', color='#d62728', 
         linewidth=2.5, markersize=8, label='Hybrid Framework (92 B fixed)')

plt.plot(payloads, aes_overhead_pct, marker='s', linestyle='--', color='#1f77b4', 
         linewidth=2.5, markersize=8, label='AES-GCM (28 B fixed)')

# Formatting the chart
plt.title('Protocol Overhead Percentage vs. Payload Size', fontsize=15, fontweight='bold', pad=15)
plt.xlabel('Payload Size (Bytes)', fontsize=13)
plt.ylabel('Relative Overhead (%)', fontsize=13)
plt.xticks(payloads, fontsize=11)
plt.yticks(fontsize=11)
plt.grid(True, linestyle='--', alpha=0.6)
plt.legend(fontsize=12)

# Annotate the data points for the Hybrid framework
for i, txt in enumerate(hybrid_overhead_pct):
    plt.annotate(f"{txt}%", (payloads[i], hybrid_overhead_pct[i]), 
                 textcoords="offset points", xytext=(0, 12), 
                 ha='center', fontsize=11, fontweight='bold', color='#d62728')

# Adjust layout and save the image
plt.tight_layout()
plt.savefig('protocol_overhead_chart.png', dpi=300)
print("Graph saved as 'protocol_overhead_chart.png'")

# Display the chart (if running in Jupyter or an IDE with display support)
plt.show()