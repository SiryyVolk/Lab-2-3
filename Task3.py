import matplotlib.pyplot as plt
from datetime import timedelta
import json
from collections import defaultdict
from datetime import datetime
from tkinter.messagebox import IGNORE

LOGFILE = "sample_auth_small.log"                                       # Log file name

def parse_auth_line(line):                                              # Function to parse a single line of the auth log
    """
    Parse an auth log line and return (timestamp, ip, event_type)
    Example auth line:
    Mar 10 13:58:01 host1 sshd[1023]: Failed password for invalid user admin from 203.0.113.45 port 52344 ssh2
    We will:
     - parse timestamp (assume year 2025)
     - extract IP (token after 'from')
     - event_type: 'failed' if 'Failed password', 'accepted' if 'Accepted password', else 'other'
    """
    parts = line.split()                                                # Split the log line into parts based on whitespace
    # timestamp: first 3 tokens 'Mar 10 13:58:01'
    ts_str = " ".join(parts[0:3])                                       # Join first three tokens to form timestamp string
    try:                                                                # Try to parse the timestamp  
        ts = datetime.strptime(f"2025 {ts_str}", "%Y %b %d %H:%M:%S")   # Parse timestamp with assumed year 2025
    except Exception:                                                   # Handle parsing errors
        ts = None                                                        
    ip = None                                                           # Initialize IP as None
    event_type = "other"                                                # Default event type
    if "Failed password" in line:                                       # Check if 'Failed password' is in the line
        event_type = "failed"                                           # Determine event type based on log content
    elif "Accepted password" in line or "Accepted publickey" in line:   
        event_type = "accepted"                                         # Determine event type based on log content
    if " from " in line:                                                # Check if ' from ' is in the line
        try:                                            
            idx = parts.index("from")                                   # Find the index of the token 'from'   
            ip = parts[idx+1]                                           # Extract the token immediately after 'from' as the IP address
        except (ValueError, IndexError):
            ip = None                                                   # Handle cases where 'from' is not found or no token follows it
    return ts, ip, event_type                                           # Return the parsed values

if __name__ == "__main__":                                              # Main execution block
    per_ip_timestamps = defaultdict(list)                               # Dictionary to hold lists of timestamps per IP
    with open(LOGFILE) as f:                                            # Open the log file
        for line in f:                                                  # Read each line in the log file
            ts, ip, event = parse_auth_line(line)                       # Parse the line
            if ts and ip and event == "failed":                         # checks that ts and ip are not null, and that event=="failed"
                                                                        # Format timestamp as 'Mar 10 13:45:01'
                ts_str = ts.strftime("%b %d %H:%M:%S")                  # convert datetime back to string
                per_ip_timestamps[ip].append(ts_str)                    # Store formatted string instead of datetime object
                                                                        # Sort timestamps for each IP
    for ip in per_ip_timestamps:                                        
        per_ip_timestamps[ip].sort()
        # Convert back to datetime objects
        per_ip_timestamps[ip] = [datetime.strptime(ts, "%b %d %H:%M:%S") for ts in per_ip_timestamps[ip]]
incidents = []                                                          # List to hold detected brute-force incidents
window = timedelta(minutes=10)                                          # Time window of 10 minutes
for ip, times in per_ip_timestamps.items():                             # Iterate over each IP and its list of timestamps
    times.sort()                                                        # Ensure timestamps are sorted  
    n = len(times)                                                      # Number of timestamps for this IP
    i = 0                                                               # Initialize start index
    while i < n:                                                        # Iterate through timestamps  
        j = i                                                           # Initialize end index
        # Expand the window
        while j + 1 < n and (times[j+1] - times[i]) <= window:  
            j += 1                                                      # Move end index forward if within the time window
        count = j - i + 1                                               # Count of failed attempts in the window
        if count >= 5:                                                  # If 5 or more failed attempts detected
            incidents.append({                                          # Record the incident details
                "ip": ip,                                               # IP address
                "count": count,                                         # Number of failed attempts
                "first": times[i].isoformat(),                          # First attempt timestamp in ISO format
                "last": times[j].isoformat()                            # Last attempt timestamp in ISO format
            })
            i = j + 1                                                   # Move start index past this window 
        else:                                                           # If fewer than 5 attempts, move start index forward
            i += 1
ips = ['203.0.113.45','203.0.113.46','198.51.100.99']                   # Example data
counts = [45, 32, 20]                                   
plt.figure(figsize=(8,4))                                               # Set figure size
plt.bar(ips, counts)                                                    # Create bar chart
plt.title("Top attacker IPs")                                           # Set title
plt.xlabel("IP")                                                        # Set x-axis label
plt.ylabel("Failed attempts")                                           # Set y-axis label
plt.tight_layout()                                                      # Adjust layout
plt.savefig("top_attackers.png")                                        # Save figure
plt.show()                                                              # Show plot
print(f"Detected {len(incidents)} brute-force incidents")               # Display number of incidents
for incident in incidents:                                              # Iterate through incidents
    print(incident)                                                     # Print each incident