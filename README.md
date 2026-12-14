LandScan LOTL lite hosts and ports discovering script
```
[LOTL] 
+ ping
+ bash
+ nc
+ telnet
+ python
+ curl
+ nmap
+ wget
Usage bash landscan.sh HOST SCAN [TIMEOUT]
example bash landscan.sh 10.0.2.3 --sweep 1
Host discovery:
 --sweep          ICMP Ping sweep
 --sweep-wget     Wget based hosts discovery
 --sweep-curl     Curl based hosts discovery
 --sweep-nmap     Nmap hosts discovery and TCP scanning
TCP port scanning:   
 --tcp-bash       TCP port scan using bash 
 --tcp-nc         TCP port scan using netcat
 --tcp-telnet     TCP port scan using telnet
 --tcp-python     TCP port scan using python
 --tcp-nmap       TCP port scan using nmap
 --tcp-curl       TCP port scan using curl
 --tcp-wget       TCP port scan using wget
UDP port scanning:
 --udp-bash       UDP port scan using bash
 --udp-nc         UDP port scan using netcat
 --udp-python     UDP port scan using python
 --udp-nmap       UDP port scan using nmap
```
